use super::{evaluate, Request};
use serde_json::Value;

fn request() -> Request {
    Request {
        schema: "guard-hook-review-pause-request.v1".into(),
        request_id: "pause-1".into(),
        custom_blocked: false,
        policy_binding_valid: true,
        exact_command_blocked: false,
        saved_decision: false,
        custom_response: false,
        reuse: None,
        containment_receipt_only: false,
        package_response: false,
        retry_peek: false,
    }
}

fn action(request: Request) -> String {
    let value: Value = serde_json::from_slice(&evaluate(&request).unwrap()).unwrap();
    value["result"]["action"].as_str().unwrap().to_owned()
}

#[test]
fn blocks_and_binding_failures_precede_every_later_disposition() {
    let mut request = request();
    request.custom_blocked = true;
    request.policy_binding_valid = false;
    request.exact_command_blocked = true;
    request.saved_decision = true;
    request.package_response = true;
    assert_eq!(action(request), "custom_block");

    let mut request = request();
    request.policy_binding_valid = false;
    request.saved_decision = true;
    assert_eq!(action(request), "policy_binding");
}

#[test]
fn exact_saved_custom_reuse_containment_package_queue_order_is_stable() {
    let mut request = request();
    request.exact_command_blocked = true;
    request.saved_decision = true;
    request.custom_response = true;
    request.reuse = Some("allowed".into());
    request.containment_receipt_only = true;
    request.package_response = true;
    assert_eq!(action(request), "exact_command_block");

    let mut request = request();
    request.saved_decision = true;
    request.custom_response = true;
    request.reuse = Some("allowed".into());
    assert_eq!(action(request), "saved_decision");

    let mut request = request();
    request.custom_response = true;
    request.reuse = Some("blocked".into());
    assert_eq!(action(request), "custom_response");

    let mut request = request();
    request.reuse = Some("pending".into());
    request.package_response = true;
    assert_eq!(action(request), "reuse");

    let mut request = request();
    request.containment_receipt_only = true;
    request.package_response = true;
    assert_eq!(action(request), "containment");

    let mut request = request();
    request.package_response = true;
    assert_eq!(action(request), "package_response");
}

#[test]
fn malformed_reuse_is_rejected_fail_closed() {
    let mut request = request();
    request.reuse = Some("allow".into());
    assert_eq!(
        evaluate(&request).unwrap_err(),
        "hook_review_pause_payload_invalid"
    );
}
