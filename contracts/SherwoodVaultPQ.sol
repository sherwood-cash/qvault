// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import "@openzeppelin/contracts-upgradeable/access/Ownable2StepUpgradeable.sol";
import "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";

/// Stylus program (pq/verifier-stylus): Poseidon2/KoalaBear 16 -> 8 compression.
interface IPoseidon2 {
  function poseidon2Compress(bytes32 left, bytes32 right) external view returns (bytes32);
}

/// Stylus program (pq/verifier-stylus): Plonky3 uni-stark verifier for the 2-in/2-out AIR.
interface IPQVerifier {
  function verify(bytes calldata proof, bytes calldata publicInputs) external view returns (bool);
}

/**
 * @title SherwoodVaultPQ
 * @notice Post-quantum PoC vault (see pq/SPEC.md, pq/THREATS.md). Independent of the v1
 *         SherwoodVault: own storage, own trees, own nullifiers. Supports native ETH (assetId 1)
 *         and one ERC20 fixed at deploy (assetId 2).
 *
 *         Upgradeable (UUPS behind an ERC1967Proxy, beta): the owner can upgrade the
 *         implementation, which is the only way to change hasher, verifier or token (they are
 *         immutables of the implementation). The owner can therefore move every asset: it is
 *         the trust root of the beta (pq/THREATS.md). Storage is append-only across upgrades;
 *         the OZ parents use ERC-7201 namespaced slots.
 *
 *         Public inputs handed to the verifier are built HERE from the call data, never
 *         taken from the caller, so the caller cannot desynchronise them from what the
 *         vault actually does with the funds. Encoding (54 KoalaBear elements, each a u32
 *         big-endian, 216 bytes):
 *
 *           root[8] | publicAmount limbs[4] | sign | extDataHash limbs[8] | assetId |
 *           inputNullifier0[8] | inputNullifier1[8] | outputCommitment0[8] | outputCommitment1[8]
 *
 *         - A digest is a bytes32 = 8 u32 big-endian words, each MUST be < P. Non-canonical
 *           words are rejected: if the verifier reduced them mod P, one nullifier would have
 *           two on-chain spellings and could be spent twice.
 *         - publicAmount = |extAmount - fee| as 4 little-endian 30-bit limbs (< 2^120),
 *           sign = 1 iff extAmount - fee < 0. Zero is always sign 0.
 *         - extDataHash = keccak256(abi.encode(chainid, vault, ExtData)); its low 240 bits as
 *           8 little-endian 30-bit limbs (< P, so injective: 120-bit collision resistance).
 */
contract SherwoodVaultPQ is ReentrancyGuard, Ownable2StepUpgradeable, UUPSUpgradeable {
  using SafeERC20 for IERC20;

  uint256 public constant P = 2130706433; // KoalaBear: 2^31 - 2^24 + 1
  uint256 public constant MAX_AMOUNT = 2**120; // exclusive bound on |extAmount|, fee, |publicAmount|
  uint256 public constant MAX_ENCRYPTED_OUTPUT_SIZE = 256;
  uint256 public constant NATIVE_ASSET_ID = 1;
  uint256 public constant TOKEN_ASSET_ID = 2;

  IPoseidon2 public immutable hasher;
  IPQVerifier public immutable verifier;
  IERC20 public immutable token;
  uint32 public constant AIR_LEVELS = 26; // Merkle depth proven by the AIR (pq/FORMAT.md)
  uint32 public immutable levels; // = AIR_LEVELS (only test harnesses override _levelsOk)

  struct ExtData {
    address recipient;
    int256 extAmount;
    address relayer;
    uint256 fee;
    bytes encryptedOutput1;
    bytes encryptedOutput2;
  }

  struct Proof {
    bytes proof;
    bytes32 root;
    bytes32[2] inputNullifiers;
    bytes32[2] outputCommitments;
  }

  struct Tree {
    mapping(uint256 => bytes32) filledSubtrees;
    mapping(bytes32 => bool) knownRoots; // never pruned, as in v1: nullifiers are the double-spend guard
    bytes32 currentRoot;
    uint32 nextIndex;
  }

  mapping(uint256 => bytes32) public zeros; // zeros[i] = empty subtree root at height i
  mapping(uint256 => Tree) internal trees; // treeIdOf(assetId, epoch) => tree
  mapping(uint256 => uint32) public currentEpoch;
  mapping(bytes32 => bool) public nullifierHashes;

  event NewCommitment(uint256 indexed assetId, bytes32 commitment, uint256 index, bytes encryptedOutput);
  event NewNullifier(bytes32 nullifier);
  event EpochRotated(uint256 indexed assetId, uint32 epoch);

  /// @custom:oz-upgrades-unsafe-allow constructor
  constructor(IPoseidon2 _hasher, IPQVerifier _verifier, IERC20 _token, uint32 _levels) {
    require(address(_hasher).code.length > 0, "hasher has no code");
    require(address(_verifier).code.length > 0, "verifier has no code");
    require(address(_token).code.length > 0, "token has no code");
    require(_levelsOk(_levels), "bad levels");
    hasher = _hasher;
    verifier = _verifier;
    token = _token;
    levels = _levels;
    _disableInitializers();
  }

  /// @notice Called once through the proxy (in the proxy's deploy tx, so it cannot be front-run).
  function initialize(address _owner, bytes32 _zeroLeaf) external initializer {
    __Ownable_init(_owner);
    _requireCanonical(_zeroLeaf);
    zeros[0] = _zeroLeaf;
    for (uint256 i = 0; i < levels; i++) {
      zeros[i + 1] = hasher.poseidon2Compress(zeros[i], zeros[i]);
    }
    _initTree(treeIdOf(NATIVE_ASSET_ID, 0));
    _initTree(treeIdOf(TOKEN_ASSET_ID, 0));
  }

  function _authorizeUpgrade(address) internal override onlyOwner {}
  /// A tree of another depth takes deposits but no proof can ever spend from it (audit I-2).
  function _levelsOk(uint32 l) internal pure virtual returns (bool) {
    return l == AIR_LEVELS;
  }


  // ------------------------------------------------------------- transact

  /// @notice Deposit (extAmount > 0), withdraw (< 0) or internal transfer (== 0) of one asset.
  /// @param inEpoch Epoch of the tree the spent notes live in; self-validating via the root check.
  function transact(uint256 assetId, uint32 inEpoch, Proof calldata a, ExtData calldata e)
    external
    payable
    nonReentrant
  {
    address tok = _tokenOf(assetId);
    require(
      e.encryptedOutput1.length <= MAX_ENCRYPTED_OUTPUT_SIZE && e.encryptedOutput2.length <= MAX_ENCRYPTED_OUTPUT_SIZE,
      "Encrypted output too large"
    );
    require(isKnownRoot(treeIdOf(assetId, inEpoch), a.root), "Invalid merkle root");
    require(a.inputNullifiers[0] != a.inputNullifiers[1], "Duplicate nullifier");
    require(!nullifierHashes[a.inputNullifiers[0]] && !nullifierHashes[a.inputNullifiers[1]], "Input is already spent");
    require(verifier.verify(a.proof, publicInputs(assetId, a, e)), "Invalid transaction proof");

    // Effects before any external transfer (CEI on top of nonReentrant).
    nullifierHashes[a.inputNullifiers[0]] = true;
    nullifierHashes[a.inputNullifiers[1]] = true;
    _insertOutputs(assetId, a.outputCommitments, e.encryptedOutput1, e.encryptedOutput2);
    emit NewNullifier(a.inputNullifiers[0]);
    emit NewNullifier(a.inputNullifiers[1]);

    if (e.extAmount > 0) {
      uint256 amt = uint256(e.extAmount);
      if (tok == address(0)) {
        require(msg.value == amt, "Incorrect ETH value");
      } else {
        require(msg.value == 0, "Unexpected ETH value");
        // Credit only what actually arrived: a fee-on-transfer token would otherwise mint
        // notes worth more than the vault holds.
        uint256 before = IERC20(tok).balanceOf(address(this));
        IERC20(tok).safeTransferFrom(msg.sender, address(this), amt);
        require(IERC20(tok).balanceOf(address(this)) - before == amt, "Fee-on-transfer not supported");
      }
    } else {
      require(msg.value == 0, "Unexpected ETH value");
      if (e.extAmount < 0) {
        require(e.recipient != address(0), "Can't withdraw to zero address");
        _send(tok, e.recipient, uint256(-e.extAmount));
      }
    }
    if (e.fee > 0) {
      require(e.relayer != address(0), "Fee to zero address");
      _send(tok, e.relayer, e.fee);
    }
  }

  function _send(address tok, address to, uint256 amt) internal {
    if (tok == address(0)) {
      (bool ok, ) = to.call{value: amt}("");
      require(ok, "ETH transfer failed");
    } else {
      IERC20(tok).safeTransfer(to, amt);
    }
  }

  function _tokenOf(uint256 assetId) internal view returns (address) {
    if (assetId == NATIVE_ASSET_ID) return address(0);
    require(assetId == TOKEN_ASSET_ID, "Unknown asset");
    return address(token);
  }

  // ------------------------------------------------------------- public-input encoding

  function extDataHash(ExtData calldata e) public view returns (bytes32) {
    return keccak256(abi.encode(block.chainid, address(this), e));
  }

  /// @notice |extAmount - fee| and its sign, with the same bounds as the AIR's 120-bit amounts.
  function publicAmount(int256 extAmount, uint256 fee) public pure returns (uint256 mag, bool neg) {
    require(fee < MAX_AMOUNT, "Invalid fee");
    require(extAmount > -int256(MAX_AMOUNT) && extAmount < int256(MAX_AMOUNT), "Invalid ext amount");
    require(
      extAmount == 0 ||
        (extAmount > 0 && uint256(extAmount) > fee) ||
        (extAmount < 0 && uint256(-extAmount) > fee),
      "ext amount must exceed fee"
    );
    int256 pa = extAmount - int256(fee);
    neg = pa < 0;
    mag = uint256(neg ? -pa : pa);
    require(mag < MAX_AMOUNT, "Invalid public amount");
  }

  function publicInputs(uint256 assetId, Proof calldata a, ExtData calldata e) public view returns (bytes memory) {
    (uint256 mag, bool neg) = publicAmount(e.extAmount, e.fee);
    uint256 h = uint256(extDataHash(e));
    bytes memory hashLimbs;
    for (uint256 i = 0; i < 8; i++) {
      hashLimbs = abi.encodePacked(hashLimbs, uint32((h >> (30 * i)) & 0x3fffffff));
    }
    require(assetId < P, "Non-canonical field element");
    return
      abi.encodePacked(
        _requireCanonical(a.root),
        abi.encodePacked(
          uint32(mag & 0x3fffffff),
          uint32((mag >> 30) & 0x3fffffff),
          uint32((mag >> 60) & 0x3fffffff),
          uint32(mag >> 90),
          uint32(neg ? 1 : 0)
        ),
        hashLimbs,
        uint32(assetId),
        _requireCanonical(a.inputNullifiers[0]),
        _requireCanonical(a.inputNullifiers[1]),
        _requireCanonical(a.outputCommitments[0]),
        _requireCanonical(a.outputCommitments[1])
      );
  }

  function _requireCanonical(bytes32 d) internal pure returns (bytes32) {
    for (uint256 i = 0; i < 8; i++) {
      require(uint32(uint256(d) >> (32 * i)) < P, "Non-canonical field element");
    }
    return d;
  }

  // ------------------------------------------------------------- trees (per assetId, epoch)

  function treeIdOf(uint256 assetId, uint32 epoch) public pure returns (uint256) {
    return uint256(keccak256(abi.encode(assetId, epoch)));
  }

  function capacity() public view returns (uint256) {
    return uint256(1) << levels;
  }

  function isKnownRoot(uint256 treeId, bytes32 root) public view returns (bool) {
    return root != 0 && trees[treeId].knownRoots[root];
  }

  function getLastRoot(uint256 treeId) external view returns (bytes32) {
    return trees[treeId].currentRoot;
  }

  function nextIndex(uint256 treeId) external view returns (uint32) {
    return trees[treeId].nextIndex;
  }

  // filledSubtrees needs no init: a level is only read after its left sibling wrote it.
  function _initTree(uint256 treeId) internal {
    trees[treeId].currentRoot = zeros[levels];
    trees[treeId].knownRoots[zeros[levels]] = true;
  }

  function _insertOutputs(uint256 assetId, bytes32[2] calldata c, bytes calldata enc0, bytes calldata enc1) internal {
    uint32 epoch = currentEpoch[assetId];
    Tree storage t = trees[treeIdOf(assetId, epoch)];
    if (uint256(t.nextIndex) + 2 > capacity()) {
      epoch += 1;
      currentEpoch[assetId] = epoch;
      _initTree(treeIdOf(assetId, epoch));
      t = trees[treeIdOf(assetId, epoch)];
      emit EpochRotated(assetId, epoch);
    }
    uint32 idx = t.nextIndex;
    uint32 cur = idx / 2;
    bytes32 node = hasher.poseidon2Compress(c[0], c[1]);
    for (uint32 i = 1; i < levels; i++) {
      if (cur % 2 == 0) {
        t.filledSubtrees[i] = node;
        node = hasher.poseidon2Compress(node, zeros[i]);
      } else {
        node = hasher.poseidon2Compress(t.filledSubtrees[i], node);
      }
      cur /= 2;
    }
    t.currentRoot = node;
    t.knownRoots[node] = true;
    t.nextIndex = idx + 2;
    uint256 g = uint256(epoch) * capacity() + idx;
    emit NewCommitment(assetId, c[0], g, enc0);
    emit NewCommitment(assetId, c[1], g + 1, enc1);
  }
}
