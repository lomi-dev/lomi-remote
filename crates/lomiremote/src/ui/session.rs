//! Route all foreground input through the authentication screen until ready.

use super::{Backend, Dashboard, sign_in::SignIn};
use crossterm::event::{KeyEvent, MouseEvent};
use ratatui::Frame;

pub(super) struct Session {
    sign_in: SignIn,
    dashboard: Dashboard,
    authenticated: bool,
    auto_configured: bool,
    pub(super) quit_requested: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyCode, KeyModifiers};
    use lomi_remote_protocol::{
        DecimalU64, HostId, RuntimeId,
        ipc::{
            LocalAuthNetwork, LocalAuthPhase, LocalAuthProvider, LocalAuthStorage, LocalCall,
            LocalHostName, LocalLoginStatus, LocalResult, LocalSharing, LocalStatus,
        },
        rpc::BoundedList,
    };
    use ratatui::{Terminal, backend::TestBackend};
    use std::sync::mpsc::{self, Receiver, SyncSender};

    struct FakeBackend {
        phase: Option<LocalAuthPhase>,
        locked: bool,
        pending_revoke: bool,
        calls: Vec<LocalCall>,
        block_async: bool,
        async_calls: Vec<LocalCall>,
        async_senders: Vec<SyncSender<Result<LocalResult, &'static str>>>,
    }

    impl FakeBackend {
        fn new(phase: LocalAuthPhase) -> Self {
            Self {
                phase: Some(phase),
                locked: false,
                pending_revoke: false,
                calls: Vec::new(),
                block_async: false,
                async_calls: Vec::new(),
                async_senders: Vec::new(),
            }
        }
    }

    impl Backend for FakeBackend {
        fn request_async(
            &mut self,
            call: LocalCall,
        ) -> Result<Receiver<Result<LocalResult, &'static str>>, &'static str> {
            self.async_calls.push(call.clone());
            if self.block_async {
                let (sender, receiver) = mpsc::sync_channel(1);
                self.async_senders.push(sender);
                Ok(receiver)
            } else {
                let result = self.request(call);
                let (sender, receiver) = mpsc::sync_channel(1);
                let _ = sender.send(result);
                Ok(receiver)
            }
        }

        fn request(&mut self, call: LocalCall) -> Result<LocalResult, &'static str> {
            self.calls.push(call.clone());
            match call {
                LocalCall::LoginStatus {} => Ok(LocalResult::LoginStatus(LocalLoginStatus {
                    phase: self.phase.ok_or("HOST_UNAVAILABLE")?,
                    storage: LocalAuthStorage::Available,
                    network: LocalAuthNetwork::Available,
                    generation: DecimalU64(1),
                    locked: self.locked,
                    pending_cloud_revoke: self.pending_revoke,
                    operation_id: None,
                    access_expires_at: None,
                    refresh_at: None,
                })),
                LocalCall::Status {} => Ok(LocalResult::Status(LocalStatus {
                    host_name: LocalHostName::try_from("Test host".to_owned()).unwrap(),
                    host_id: HostId::from_bytes([1; 16]).unwrap(),
                    runtime_id: RuntimeId::from_bytes([2; 16]).unwrap(),
                    sharing: LocalSharing::Disabled,
                })),
                LocalCall::Workspaces {} => Ok(LocalResult::Workspaces(BoundedList(Vec::new()))),
                LocalCall::AuthConfigure(_) => {
                    self.phase = Some(LocalAuthPhase::Idle);
                    Ok(LocalResult::AuthConfigured {})
                }
                _ => Err("UNEXPECTED_REQUEST"),
            }
        }
    }

    fn frame(session: &Session) -> String {
        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        terminal.draw(|frame| session.draw(frame)).unwrap();
        terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|cell| cell.symbol())
            .collect()
    }

    #[test]
    fn sign_in_on_unconfigured_host_configures_storage_then_starts_login() {
        let mut backend = FakeBackend::new(LocalAuthPhase::Unconfigured);
        // A boot-mode Host must get the file even where a login Keychain exists.
        let mut session = Session::new(Dashboard {
            start_mode: Some(lomi_remote_protocol::ipc::LocalStartMode::Boot),
            ..Dashboard::default()
        });
        session.poll(&mut backend);
        session.dispatch_key(
            KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
            &mut backend,
        );
        let text = frame(&session);
        assert!(!text.contains("Keychain"));
        assert!(!text.contains("Configure sign in"));
        if crate::bootstrap::public_release_pins().is_none() {
            // Debug builds without release pins cannot configure sign-in.
            assert!(
                !backend
                    .calls
                    .iter()
                    .any(|call| matches!(call, LocalCall::AuthConfigure(_)))
            );
            return;
        }
        if !cfg!(windows) {
            // A boot-mode Host has no encrypted store: plaintext storage is
            // never chosen without the person's explicit consent.
            assert!(
                !backend
                    .calls
                    .iter()
                    .any(|call| matches!(call, LocalCall::AuthConfigure(_)))
            );
            assert!(text.contains("--ack-os-permissions-only"), "{text}");
            return;
        }
        assert!(backend.calls.iter().any(|call| matches!(
            call,
            LocalCall::AuthConfigure(request)
                if request.configuration.provider == LocalAuthProvider::WindowsDpapi
        )));
        backend.calls.clear();
        backend.async_calls.clear();
        session.poll(&mut backend);
        assert!(
            backend
                .calls
                .iter()
                .chain(&backend.async_calls)
                .any(|call| matches!(call, LocalCall::LoginStart(_)))
        );
    }

    #[test]
    fn sign_in_pressed_before_first_status_still_configures_and_starts_login() {
        if crate::bootstrap::public_release_pins().is_none() {
            return;
        }
        let mut backend = FakeBackend::new(LocalAuthPhase::Unconfigured);
        backend.block_async = true;
        let mut session = Session::new(Dashboard::default());
        session.poll(&mut backend);
        // Enter lands while the first status request is still in flight.
        session.dispatch_key(
            KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
            &mut backend,
        );
        let status = backend.request(LocalCall::LoginStatus {});
        backend.async_senders.remove(0).send(status).unwrap();
        backend.block_async = false;
        for _ in 0..4 {
            session.poll(&mut backend);
        }
        let configures = backend
            .calls
            .iter()
            .filter(|call| matches!(call, LocalCall::AuthConfigure(_)))
            .count();
        if !cfg!(windows) {
            // Without a login session the only store is plaintext, which
            // needs explicit consent, so nothing is configured silently.
            assert_eq!(configures, 0);
            return;
        }
        assert_eq!(configures, 1);
        assert!(
            backend
                .async_calls
                .iter()
                .any(|call| matches!(call, LocalCall::LoginStart(_)))
        );
        assert!(!frame(&session).contains("Keychain"));
    }

    #[test]
    fn welcome_is_first_frame_before_any_host_or_workspace_call() {
        let session = Session::new(Dashboard::default());
        let text = frame(&session);
        assert!(text.contains("lomi"));
        assert!(text.contains("Sign in"));
        assert!(!text.contains("No workspaces"));
        assert!(!session.authenticated);
    }

    #[test]
    fn blocked_auth_poll_keeps_event_dispatch_responsive_and_does_not_overlap() {
        let mut backend = FakeBackend::new(LocalAuthPhase::Idle);
        backend.block_async = true;
        let mut session = Session::new(Dashboard::default());

        session.poll(&mut backend);
        assert_eq!(backend.async_calls, [LocalCall::LoginStatus {}]);
        assert!(!session.dispatch_key(
            KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE),
            &mut backend
        ));
        session.poll(&mut backend);
        assert_eq!(backend.async_calls, [LocalCall::LoginStatus {}]);
        assert_eq!(backend.async_senders.len(), 1);
    }

    #[test]
    fn queued_sign_in_is_discarded_if_pending_status_returns_ready() {
        let mut backend = FakeBackend::new(LocalAuthPhase::Idle);
        backend.block_async = true;
        let mut session = Session::new(Dashboard::default());
        session.poll(&mut backend);
        assert!(session.dispatch_key(
            KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
            &mut backend
        ));

        backend.async_senders[0]
            .send(Ok(LocalResult::LoginStatus(LocalLoginStatus {
                phase: LocalAuthPhase::Ready,
                storage: LocalAuthStorage::Available,
                network: LocalAuthNetwork::Available,
                generation: DecimalU64(1),
                locked: false,
                pending_cloud_revoke: false,
                operation_id: None,
                access_expires_at: None,
                refresh_at: None,
            })))
            .unwrap();
        session.poll(&mut backend);

        assert!(session.authenticated);
        assert!(
            backend
                .async_calls
                .iter()
                .all(|call| !matches!(call, LocalCall::LoginStart(_)))
        );
    }

    #[test]
    fn unauthenticated_navigation_cannot_reach_dashboard_reads_or_mutations() {
        for phase in [
            LocalAuthPhase::Unconfigured,
            LocalAuthPhase::Idle,
            LocalAuthPhase::Initializing,
            LocalAuthPhase::AwaitingApproval,
            LocalAuthPhase::Exchanging,
            LocalAuthPhase::Registering,
            LocalAuthPhase::Locked,
            LocalAuthPhase::PendingRevoke,
            LocalAuthPhase::Unavailable,
        ] {
            let mut backend = FakeBackend::new(phase);
            let mut session = Session::new(Dashboard::default());
            session.poll(&mut backend);
            frame(&session);
            for code in [
                KeyCode::Char('a'),
                KeyCode::Char('/'),
                KeyCode::Up,
                KeyCode::Down,
                KeyCode::Char('?'),
            ] {
                assert!(
                    session.dispatch_key(KeyEvent::new(code, KeyModifiers::NONE), &mut backend)
                );
            }
            assert!(!session.handle_paste("/private/workspace"));
            assert!(
                backend
                    .calls
                    .iter()
                    .all(|call| matches!(call, LocalCall::LoginStatus {})),
                "{phase:?}: {:?}",
                backend.calls
            );
            assert!(!session.authenticated);
        }
    }

    #[test]
    fn ready_enters_dashboard_once_and_polling_does_not_reload_workspaces() {
        let mut backend = FakeBackend::new(LocalAuthPhase::Idle);
        let mut session = Session::new(Dashboard::default());
        session.poll(&mut backend);
        backend.phase = Some(LocalAuthPhase::Ready);
        assert!(session.poll(&mut backend));
        assert!(session.authenticated);
        assert!(frame(&session).contains("Create new workspace"));
        assert_eq!(
            backend
                .calls
                .iter()
                .filter(|call| matches!(call, LocalCall::Workspaces {}))
                .count(),
            1
        );
        backend.calls.clear();
        session.poll(&mut backend);
        // Only the login status is polled while the connect screen is closed; nothing reloads.
        assert!(
            backend
                .calls
                .iter()
                .all(|call| matches!(call, LocalCall::LoginStatus {}))
        );
    }

    #[test]
    fn logout_revoke_lock_and_lost_host_drop_dashboard_and_its_overlays() {
        for loss in 0..4 {
            let mut backend = FakeBackend::new(LocalAuthPhase::Ready);
            let mut session = Session::new(Dashboard::default());
            session.poll(&mut backend);
            session.dashboard.help = true;
            session.dashboard.search_query = "private project".to_owned();
            match loss {
                0 => backend.phase = Some(LocalAuthPhase::Idle),
                1 => backend.pending_revoke = true,
                2 => backend.locked = true,
                _ => backend.phase = None,
            }
            backend.calls.clear();
            assert!(session.poll(&mut backend));
            assert!(!session.authenticated);
            assert!(!session.dashboard.help);
            assert!(session.dashboard.search_query.is_empty());
            let text = frame(&session);
            assert!(text.contains("lomi"));
            assert!(!text.contains("private project"));
            assert!(
                backend
                    .calls
                    .iter()
                    .all(|call| matches!(call, LocalCall::LoginStatus {}))
            );
        }
    }
}

impl Session {
    pub(super) fn new(dashboard: Dashboard) -> Self {
        Self {
            sign_in: SignIn::default(),
            dashboard,
            authenticated: false,
            auto_configured: false,
            quit_requested: false,
        }
    }

    pub(super) fn poll(&mut self, backend: &mut impl Backend) -> bool {
        let changed = self.sign_in.poll(backend);
        self.maybe_configure(backend);
        let ready = self.sign_in.ready();
        if ready == self.authenticated {
            return if ready {
                self.dashboard.poll_connect(backend)
            } else {
                changed
            };
        }
        self.authenticated = ready;
        if ready {
            self.dashboard.refresh(backend);
        } else {
            // Drop panels, transient codes, confirmations and input targets on
            // logout, revocation, or loss of the authenticated Host connection.
            self.dashboard = Dashboard {
                start_mode: self.dashboard.start_mode,
                ..Dashboard::default()
            };
        }
        true
    }

    pub(super) fn draw(&self, frame: &mut Frame) {
        if self.authenticated {
            self.dashboard.draw(frame);
        } else {
            self.sign_in.draw(frame);
        }
    }

    pub(super) fn dispatch_key(&mut self, key: KeyEvent, backend: &mut impl Backend) -> bool {
        if self.authenticated {
            self.dashboard.dispatch_key(key, backend)
        } else {
            let keep_running = self.sign_in.handle_key(key, backend);
            self.maybe_configure(backend);
            keep_running
        }
    }

    pub(super) fn handle_mouse(&mut self, event: MouseEvent, backend: &mut impl Backend) -> bool {
        if self.authenticated {
            let changed = self.dashboard.handle_mouse(event, backend);
            self.quit_requested = self.dashboard.quit_requested;
            changed
        } else {
            let changed = self.sign_in.handle_mouse(event, backend);
            self.maybe_configure(backend);
            changed
        }
    }

    pub(super) fn handle_paste(&mut self, text: &str) -> bool {
        self.authenticated && self.dashboard.handle_paste(text)
    }

    pub(super) fn hoverable(&self, column: u16, row: u16) -> bool {
        if self.authenticated {
            self.dashboard.hoverable(column, row)
        } else {
            self.sign_in.hoverable(column, row)
        }
    }

    /// Sign in on an unconfigured Host sets up credential storage silently,
    /// then continues straight into the browser sign-in.
    fn maybe_configure(&mut self, backend: &mut impl Backend) {
        if !self.sign_in.take_configuration_request() {
            return;
        }
        // Configure at most once per session so a stale status cannot loop.
        if !self.auto_configured && self.dashboard.configure_auth_automatically(backend) {
            self.auto_configured = true;
            self.sign_in.configuration_saved();
        } else {
            self.sign_in.configuration_error(
                self.dashboard
                    .login_message
                    .unwrap_or("Sign-in could not be prepared. Restart Lomi Remote and try again."),
            );
        }
    }
}
