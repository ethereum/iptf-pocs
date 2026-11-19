// SPDX-License-Identifier: MIT
pragma solidity 0.8.34;

import {IProofSystem} from "eez/interfaces/IProofSystem.sol";
import {IRiscZeroVerifier} from "risc0/IRiscZeroVerifier.sol";

/// @notice SPEC 5.5. Pins the batch and leg program keys, the three committee approval
///         addresses and the verifier. None of them changes; a change is a new adapter.
contract ProofAdapter is IProofSystem {
    IRiscZeroVerifier public immutable verifier;
    bytes32 public immutable batchKey;
    bytes32 public immutable legKey;
    address internal immutable approval1;
    address internal immutable approval2;
    address internal immutable approval3;

    constructor(IRiscZeroVerifier verifier_, bytes32 batchKey_, bytes32 legKey_, address[3] memory approvals) {
        verifier = verifier_;
        batchKey = batchKey_;
        legKey = legKey_;
        (approval1, approval2, approval3) = (approvals[0], approvals[1], approvals[2]);
    }

    /// @notice Batch proof check. The batch journal is the 32-byte public inputs hash.
    function verify(bytes calldata proof, bytes32 publicInputsHash) external view returns (bool) {
        try verifier.verify(proof, batchKey, sha256(abi.encodePacked(publicInputsHash))) {
            return true;
        } catch {
            return false;
        }
    }

    /// @notice Leg proof check. The leg journal is the leg data of SPEC 4.10. Reverts on failure.
    function verifyLeg(bytes calldata seal, bytes calldata legData) external view {
        verifier.verify(seal, legKey, sha256(legData));
    }

    function approvalAddresses() external view returns (address[3] memory) {
        return [approval1, approval2, approval3];
    }
}
