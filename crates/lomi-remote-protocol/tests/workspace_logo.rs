//! Wire shapes of the workspace logo IPC call.
use lomi_remote_protocol::ipc::{LocalCall, LocalWorkspaceLogoSet};

const ID: &str = "11111111-1111-4111-8111-111111111111";

fn call(image: &str) -> String {
    format!(
        r#"{{"method":"workspace.logo.set","params":{{"target":{{"workspaceId":"{ID}","operatorIntent":"confirmed"}},"image":{image}}}}}"#
    )
}

#[test]
fn logo_set_round_trips_and_none_means_automatic() {
    let picked = call(r#"{"mime":"image/png","data":"AQID"}"#);
    let LocalCall::WorkspaceLogoSet(LocalWorkspaceLogoSet {
        image: Some(image), ..
    }) = serde_json::from_str(&picked).unwrap()
    else {
        panic!("picked image");
    };
    assert_eq!(image.data.decode(), [1, 2, 3]);
    let auto = call("null");
    let parsed: LocalCall = serde_json::from_str(&auto).unwrap();
    assert!(matches!(&parsed, LocalCall::WorkspaceLogoSet(p) if p.image.is_none()));
    assert_eq!(serde_json::to_string(&parsed).unwrap(), auto);
}

#[test]
fn logo_set_rejects_bad_images() {
    for bad in [
        r#"{"mime":"image/gif","data":"AQID"}"#.to_string(),
        r#"{"mime":"image/png","data":"AQI"}"#.to_string(),
        r#"{"mime":"image/png","data":""}"#.to_string(),
        format!(
            r#"{{"mime":"image/png","data":"{}"}}"#,
            "AAAA".repeat(43_700)
        ),
        r#"{"mime":"image/png","data":"AQID","x":1}"#.to_string(),
    ] {
        assert!(
            serde_json::from_str::<LocalCall>(&call(&bad)).is_err(),
            "{bad}"
        );
    }
}
