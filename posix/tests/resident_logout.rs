#[test]
fn resident_logout_uses_only_retained_process_owners_and_keeps_its_rpc_client() {
    let source = include_str!("../../service-manager/src/bootstrap.rs");
    let session = include_str!("../../service-manager/src/session.rs");
    for legacy in [
        "terminate_process_tree",
        "open_handle_for_process_id",
        "process::list",
        "parent_pid",
    ] {
        assert!(!source.contains(legacy));
        assert!(!session.contains(legacy));
    }
    let pending = source
        .split("struct PendingLogout {")
        .nth(1)
        .unwrap()
        .split("impl Runtime {")
        .next()
        .unwrap();
    assert!(pending.contains("session: ActiveSession"));
    assert!(pending.contains("plan: SessionTeardown"));
    assert!(pending.contains("client: mochios_posix_client::Client<"));
    let begin = source
        .split("Action::ShutDown | Action::Restart | Action::LogOut => {")
        .nth(1)
        .unwrap();
    assert!(begin.contains("runtime.posix_endpoint"));
    assert!(begin.contains("SessionTeardown::begin("));
    assert!(begin.contains("&runtime.session_processes"));
    let (begin, commit) = begin.split_once("if let Err(error) = consent_session.native(session.id, false)").unwrap();
    assert!(begin.contains("include_retired_shells"));
    assert!(begin.contains("PreparedAction::LogOut(PendingLogout"));
    assert!(source.find("service_launcher::session_user(session.identity.uid)").unwrap()
        < source.rfind("keychain_control::lock(keychain)").unwrap());
    assert!(!begin.contains("keychain_control::lock"));
    assert!(begin.find("Some(keychain)").unwrap()
        < begin.find("presenter_prewarm_allowed = false").unwrap());
    let (commit, lock) = commit.split_once("match runtime.authenticate_session").unwrap();
    assert!(lock.contains("session.identity"));
    assert!(commit.split_whitespace().collect::<String>().contains("pending_logout=Some(logout);continue;"));
    assert!(commit.find("keychain_control::lock").unwrap()
        < commit.find("pending_logout = Some(logout)").unwrap());
    assert!(!begin.contains("authenticate_session"));
    assert!(!begin.contains("active_session = None"));
    assert!(!begin.contains("request.action, session.id, 0"));
}

#[test]
fn resident_acknowledges_binder_last_and_only_complete_teardown_can_start_login() {
    let source = include_str!("../../service-manager/src/bootstrap.rs");
    let pending = source
        .split("(pending_logout.as_mut(), runtime.as_mut())")
        .nth(1)
        .unwrap()
        .split("let received =")
        .next()
        .unwrap();
    let compact: String = pending
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect();
    assert!(compact.contains(
        "!logout.acknowledged&&logout.plan.pending_root()==Some(logout.session.binder_pid)"
    ));
    assert!(
        pending.find("reply_session_status(").unwrap() < pending.find("logout.plan.step(").unwrap()
    );
    assert!(pending.contains("terminate_owned_root(&logout.client, &mut runtime.session_processes"));
    let success = pending
        .split("Ok(true) => {")
        .nth(1)
        .unwrap()
        .split("Ok(false)")
        .next()
        .unwrap();
    assert!(success.contains("pending_logout = None"));
    assert!(success.contains("active_session.take()"));
    assert!(success.contains("runtime.login_next_session(previous)"));
    let failure = pending.split("Err(error) => {").nth(1).unwrap();
    for forbidden in [
        "active_session.take",
        "login_next_session",
        "pending_logout = None",
        "session_processes.remove",
    ] {
        assert!(!failure.contains(forbidden));
    }
    assert!(failure.contains("logout.last_error != Some(status)"));
    assert!(failure.contains("sleep_milliseconds(10)"));
}

#[test]
fn pending_logout_blocks_new_portal_launches_and_session_actions_without_losing_identity() {
    let source = include_str!("../../service-manager/src/bootstrap.rs");
    let resident = source.split("fn resident(").nth(1).unwrap();
    let compact: String = resident
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect();
    assert!(compact
        .contains("letavailable_session=ifpending_logout.is_none(){active_session}else{None}"));
    assert!(resident.contains("sender_process != Some(session.binder_pid)"));
    assert!(resident.contains("request.session_id != session.id"));
    let busy = resident
        .split("if pending_logout.is_some() {")
        .nth(1)
        .unwrap()
        .split("let Some(runtime)")
        .next()
        .unwrap();
    assert!(busy.contains("mochi_user_syscall::EAGAIN"));
    assert!(busy.contains("continue;"));
}

#[test]
fn unpublished_launches_are_recorded_before_readiness_and_reclaimed_without_new_login() {
    let source = include_str!("../../service-manager/src/bootstrap.rs");
    let launch = source
        .split("fn launch_session_image(")
        .nth(1)
        .unwrap()
        .split("fn create(")
        .next()
        .unwrap();
    assert!(
        launch
            .find("session_processes.insert(id, process)")
            .unwrap()
            < launch.find("unpublished_session_roots.push(id)").unwrap()
    );
    let login = source
        .split("fn login_next_session(")
        .nth(1)
        .unwrap()
        .split("fn schedule_failed_session_cleanup(")
        .next()
        .unwrap();
    assert!(
        login.find("failed_session_cleanup.is_some()").unwrap()
            < login.find("self.launch_next_session(previous)").unwrap()
    );
    assert!(login.contains("!self.unpublished_session_roots.is_empty()"));
    assert!(login.contains("self.schedule_failed_session_cleanup()"));
    let schedule = source
        .split("fn schedule_failed_session_cleanup(")
        .nth(1)
        .unwrap()
        .split("fn retry_failed_session_cleanup(")
        .next()
        .unwrap();
    assert!(schedule.contains("SessionTeardown::begin_failed_launch("));
    assert!(schedule.contains("&self.session_processes"));
    assert!(
        schedule
            .find("self.failed_session_cleanup = Some(")
            .unwrap()
            < schedule
                .find("self.unpublished_session_roots.clear()")
                .unwrap()
    );
    let retry = source
        .split("fn retry_failed_session_cleanup(")
        .nth(1)
        .unwrap()
        .split("fn launch_next_session(")
        .next()
        .unwrap();
    assert!(retry.contains("terminate_owned_root(&cleanup.client, &mut self.session_processes"));
    assert!(retry.contains("Ok(true) => self.failed_session_cleanup = None"));
    let failure = retry.split("Err(error) => {").nth(1).unwrap();
    assert!(!failure.contains("session_processes.remove"));
    assert!(!failure.contains("failed_session_cleanup = None"));
    assert!(failure.contains("sleep_milliseconds(10)"));
    let resident = source.split("fn resident(").nth(1).unwrap();
    assert!(resident.contains("runtime.schedule_failed_session_cleanup()"));
    assert!(resident.contains("runtime.retry_failed_session_cleanup()"));
}

#[test]
fn only_the_initial_login_can_consume_the_auto_login_preference() {
    let bootstrap = include_str!("../../service-manager/src/bootstrap.rs");
    let launcher = include_str!("../../service-manager/src/service_launcher.rs");
    let login = include_str!("../../secure-ui/src/login.rs");
    assert_eq!(bootstrap.matches("LoginMode::Boot").count(), 1);
    assert!(bootstrap.contains("self.authenticate_session(None)?"));
    assert!(bootstrap.contains("service_launcher::LoginMode::AfterLogout"));
    assert!(launcher.contains("LoginMode::AfterLogout => {}"));
    assert!(launcher.contains(r#"LoginMode::Boot => arguments.push(alloc::string::String::from("--initial-login"))"#));
    assert!(login.contains(r#"is_lock_screen || !std::env::args().any(|arg| arg == "--initial-login")"#));
}

#[test]
fn power_actions_require_the_active_shell_and_both_barriers() {
    let source = include_str!("../../service-manager/src/bootstrap.rs");
    let resident = source.split_once("fn resident(").unwrap().1;
    let prepare = resident.split_once("let sender_process =").unwrap().1;
    let (authorize, after_sync) = prepare.split_once("crate::power::sync(").unwrap();
    assert!(authorize.contains("sender_process != Some(session.binder_pid)"));
    assert!(authorize.contains("request.session_id != session.id"));
    assert!(authorize.contains("transition.supported()"));
    assert!(after_sync.contains("consent_session.native(session.id, false)"));
    let finish = resident.split_once("let result = logout.plan.step").unwrap().1;
    let (success, _) = finish.split_once("Ok(false)").unwrap();
    assert!(success.contains("Ok(true) =>"));
    assert!(success.contains("transition.finish(runtime.filesystem_endpoint)"));
    assert_eq!(resident.matches("transition.finish(").count(), 1);
}
