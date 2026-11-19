// SPDX-License-Identifier: MIT
pragma solidity 0.8.34;

import {Script, console} from "forge-std/Script.sol";
import {Config} from "forge-std/Config.sol";
import {EEZ} from "eez/EEZ.sol";
import {IRiscZeroVerifier} from "risc0/IRiscZeroVerifier.sol";
import {RiscZeroGroth16Verifier} from "risc0/groth16/RiscZeroGroth16Verifier.sol";
import {ControlID} from "risc0/groth16/ControlID.sol";
import {RiscZeroMockVerifier} from "risc0/test/RiscZeroMockVerifier.sol";
import {ProofAdapter} from "../src/ProofAdapter.sol";
import {PolicyContract} from "../src/PolicyContract.sol";
import {DemoToken} from "../src/DemoToken.sol";

/// @title Deploy
/// @notice SPEC 6.1 steps 1 to 3 and the registration of one zone, `zone`. With `eez` zero
///         the script deploys a new EEZ first; otherwise the zone registers with that EEZ. The
///         guests fix the policy contract's address, a CREATE address of the deployer, so the
///         contracts deploy in this order from the zone's own account with no transaction
///         before them. `use_mock_verifier` swaps the RISC Zero Groth16 verifier for its mock.
/// @dev The `console.log` labels are parsed by the host (`crates/host/src/chain.rs`). They are
///      an interface: do not reword them.
contract Deploy is Script, Config {
    function run() public {
        _loadConfig("./deployments.toml", false);
        bytes32 genesis = config.get("genesis_root").toBytes32();
        string memory zone = config.get("zone").toString();
        address existing = config.get("eez").toAddress();

        vm.startBroadcast();

        EEZ eez = existing == address(0) ? new EEZ(config.get("recovery").toAddress()) : EEZ(existing);
        console.log("EEZ:", address(eez));

        IRiscZeroVerifier verifier = config.get("use_mock_verifier").toBool()
            ? IRiscZeroVerifier(new RiscZeroMockVerifier(bytes4(0xffffffff)))
            : IRiscZeroVerifier(new RiscZeroGroth16Verifier(ControlID.CONTROL_ROOT, ControlID.BN254_CONTROL_ID));
        console.log("Verifier:", address(verifier));

        address[] memory listed = config.get(string.concat("approvals_", zone)).toAddressArray();
        require(listed.length == 3, "three approval addresses");
        address[3] memory approvals = [listed[0], listed[1], listed[2]];
        ProofAdapter adapter = new ProofAdapter(
            verifier, config.get("batch_key").toBytes32(), config.get("leg_key").toBytes32(), approvals
        );
        console.log("ProofAdapter:", address(adapter));

        PolicyContract policy = new PolicyContract(eez, genesis, adapter, _params());
        console.log("PolicyContract:", address(policy));

        DemoToken token = new DemoToken();
        console.log("DemoToken:", address(token));

        uint64 rollupId = eez.registerRollup(address(policy), genesis);
        console.log("RollupId:", rollupId);

        vm.stopBroadcast();
    }

    function _params() internal view returns (PolicyContract.Params memory) {
        return PolicyContract.Params({
            cadence: config.get("cadence").toUint64(),
            skew: config.get("skew").toUint64(),
            forceDelay: config.get("force_delay").toUint64(),
            slots: config.get("slots").toUint64(),
            adapterTimelock: config.get("adapter_timelock").toUint64(),
            fee: config.get("fee").toUint256()
        });
    }
}
