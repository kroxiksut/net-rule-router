import QtQuick
import QtTest
import "../../../qml/flows" as Flows

Item {
    id: fixture
    property var prefs: ({})
    property var interfacesRowsAll: []
    property alias interfacesModel: rows
    property int uiRevision: 0
    property int policyWrites: 0
    property string statusLine: ""
    property var routePolicyController: ({
        pushRouteBindingToService: function() { fixture.policyWrites += 1 }
    })
    function _routingBackendConnected() { return true }
    function emitPrefs() {}
    function tr(key, fallback) { return fallback }

    ListModel { id: rows }
    Flows.InterfacesRolesController { id: controller; root: fixture }

    TestCase {
        name: "AdapterAutoConfirmation"

        function test_other_tunnel_with_matching_name_is_not_confirmed() {
            fixture.prefs = {
                selectedSecondaryInterfaceId: "win-adapter:{old-a}",
                selectedSecondaryInterfaceName: "NRR54 Lab VPN",
                secondaryRoleUserConfirmed: true,
                autoConfirmAdapterIdChange: true,
                showBluetoothAdapters: true
            }
            fixture.interfacesRowsAll = [{
                persistentId: "win-adapter:{other-b}",
                name: "NRR54 Lab VPN Other",
                description: "Nrr54Lab Tunnel",
                availability: "available",
                routeState: "not-selected",
                selectedRole: ""
            }]
            fixture.policyWrites = 0

            controller._reapplyInterfaceRolesFromPrefs()
            wait(20)

            compare(fixture.prefs.selectedSecondaryInterfaceId, "win-adapter:{old-a}",
                    "A different tunnel must not replace the user's confirmed binding by name alone")
            compare(fixture.policyWrites, 0,
                    "The GUI must not send a user-confirmed policy update for an unconfirmed tunnel")
        }
    }
}
