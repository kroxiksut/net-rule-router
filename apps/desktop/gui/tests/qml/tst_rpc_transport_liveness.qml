import QtQuick
import QtTest
import "../../../qml/flows" as Flows

TestCase {
    name: "RpcTransportLiveness"

    Flows.RpcTransport { id: rpc }

    function init() {
        rpc.pendingRpc = ({})
        rpc.pendingLongRpc = ({})
    }

    function test_long_call_is_tracked_until_response() {
        // Force evaluation before registration, as the real health poll does.
        compare(rpc.longCallInFlight, false)
        var answered = false
        rpc.registerLongRpcCallback("preview", function(ok) { answered = ok })
        compare(rpc.longCallInFlight, true)
        rpc.handleRpcResponse("preview", true, ({}), "", "")
        compare(answered, true)
        compare(rpc.longCallInFlight, false)
    }

    function test_one_completed_call_does_not_unmark_another() {
        compare(rpc.longCallInFlight, false)
        rpc.registerLongRpcCallback("first", function() {})
        rpc.registerLongRpcCallback("second", function() {})
        compare(rpc.longCallInFlight, true)
        rpc.handleRpcResponse("first", true, ({}), "", "")
        compare(rpc.longCallInFlight, true)
        rpc.handleRpcResponse("second", true, ({}), "", "")
        compare(rpc.longCallInFlight, false)
    }

    function test_expired_call_releases_liveness_suppression() {
        compare(rpc.longCallInFlight, false)
        var error = ""
        rpc.registerLongRpcCallback("expired", function(ok, payload, code) { error = code })
        compare(rpc.longCallInFlight, true)
        rpc.pendingRpc["expired"].deadline = Date.now() - 1
        rpc.gcPendingRpc()
        compare(error, "rpc-timed-out")
        compare(rpc.longCallInFlight, false)
    }

    function test_response_invalidates_a_previously_true_binding() {
        rpc.registerLongRpcCallback("response", function() {})
        // Establish the state a working registration must expose, then verify
        // the independent removal edge even on the old implementation.
        rpc.pendingLongRpc = Object.assign({}, rpc.pendingLongRpc)
        compare(rpc.longCallInFlight, true)
        rpc.handleRpcResponse("response", true, ({}), "", "")
        compare(rpc.longCallInFlight, false)
    }

    function test_timeout_invalidates_a_previously_true_binding() {
        var error = ""
        rpc.registerLongRpcCallback("expired", function(ok, payload, code) { error = code })
        rpc.pendingLongRpc = Object.assign({}, rpc.pendingLongRpc)
        compare(rpc.longCallInFlight, true)
        rpc.pendingRpc["expired"].deadline = Date.now() - 1
        rpc.gcPendingRpc()
        compare(error, "rpc-timed-out")
        compare(rpc.longCallInFlight, false)
    }
}
