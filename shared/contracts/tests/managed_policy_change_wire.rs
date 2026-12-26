use nrr_shared::ipc::{ipc_operation_catalog, IpcClientProfile, IpcOperationName};
use nrr_shared::ipc_transport::{canonical_operation_class, ACTION_CHANGE_MACHINE_SETTINGS};

#[test]
fn managed_policy_change_uses_machine_settings_authority_for_interactive_clients() {
    let op = IpcOperationName::from_slug("managed-policy.change").expect("registered operation");
    let spec = ipc_operation_catalog()
        .iter()
        .find(|spec| spec.name == op)
        .expect("catalogued operation");
    let class = canonical_operation_class(op, &serde_json::Value::Null);
    assert!(class.requires_elevation());
    assert!(class.is_mutating());
    assert_eq!(
        class.authorization_action(),
        Some(ACTION_CHANGE_MACHINE_SETTINGS)
    );
    assert!(spec.requires_service_mutation_privilege);
    assert_eq!(
        spec.allowed_clients,
        &[IpcClientProfile::GuiInteractive, IpcClientProfile::Tui]
    );
}
