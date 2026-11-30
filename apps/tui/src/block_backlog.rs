//! Blocks the service kept while no NetRuleRouter surface was open: read once
//! per connection and told as one notice. A user dismissing that notice
//! acknowledges only the summary it carried, so another surface can repeat
//! it if this terminal closes before the user answers.

use nrr_client_logic::block_notices::{backlog_summary, BacklogSummary};
use nrr_ipc_client::IpcClient;
use nrr_shared::display_text::display_text;
use nrr_shared::ipc::IpcOperationName;
use nrr_shared::ipc_payloads::{
    BlockNoticeJournalAckRequest, BlockNoticeJournalAckResponse, BlockNoticeJournalListRequest,
    BlockNoticeJournalListResponse,
};

use crate::backend::{Job, Reply};
use crate::feed::About;
use crate::i18n::Texts;
use crate::keys;
use crate::screens::suggestions::call;
use crate::state::{AppState, Effect, Notice, NoticeLevel};

#[derive(Debug, Default)]
pub struct BlockBacklogState {
    loading: bool,
    /// Read but not yet told; announced on the next tick with texts in hand.
    unannounced: Option<BacklogSummary>,
}

/// Read the backlog. Called when the link comes up, after which live pushes
/// carry every new block.
pub fn drain(app: &mut AppState) {
    if !app.link.is_connected() || app.block_backlog.loading {
        return;
    }
    app.block_backlog.loading = true;
    app.outbox.push(list_job());
}

fn list_job() -> Job {
    Box::new(|client: &dyn IpcClient| {
        let answer: Result<BlockNoticeJournalListResponse, _> = call(
            client,
            IpcOperationName::BlockNoticeJournalList,
            &BlockNoticeJournalListRequest {},
        );
        Reply::new(move |app| {
            app.block_backlog.loading = false;
            let Some(summary) = answer.ok().and_then(|a| backlog_summary(&a.entries)) else {
                return;
            };
            app.block_backlog.unannounced = Some(summary);
        })
    })
}

pub(crate) fn acknowledge(app: &mut AppState, through_id: i64) {
    if through_id > 0 {
        app.outbox.push(ack_job(through_id));
    }
}

fn ack_job(through_id: i64) -> Job {
    Box::new(move |client: &dyn IpcClient| {
        // A failed acknowledgement only means the summary comes again.
        let _: Result<BlockNoticeJournalAckResponse, _> = call(
            client,
            IpcOperationName::BlockNoticeJournalAck,
            &BlockNoticeJournalAckRequest { through_id },
        );
        Reply::new(|_| {})
    })
}

/// Tell the summary read last, once.
pub fn announce(app: &mut AppState, texts: &Texts, now: std::time::Instant) -> Vec<Effect> {
    let Some(summary) = app.block_backlog.unannounced.take() else {
        return Vec::new();
    };
    if crate::notice_mutes::muted(app, "block-notice-backlog") {
        acknowledge(app, summary.through_id);
        return Vec::new();
    }
    let mut body = texts.counted(keys::BLOCK_NOTICE_BACKLOG_COUNTED, summary.count);
    // Hiding addresses drops the list, as the window's card does.
    let private = body.clone();
    if !summary.shown.is_empty() {
        let shown: Vec<_> = summary.shown.iter().map(|d| display_text(d)).collect();
        let mut list = shown.join(", ");
        if summary.more > 0 {
            list.push_str(", ");
            list.push_str(&texts.fill(
                keys::BLOCK_NOTICE_BACKLOG_MORE,
                &[("count", summary.more.to_string())],
            ));
        }
        body.push(' ');
        body.push_str(&texts.fill(keys::BLOCK_NOTICE_BACKLOG_DESTINATIONS, &[("list", list)]));
    }
    let notice = Notice::new(
        NoticeLevel::Warning,
        texts.get(keys::BLOCK_NOTICE_BACKLOG_TITLE),
        body,
    )
    .private(private)
    .about(About::Kind("block-notice-backlog"))
    .backlog_through(summary.through_id);
    app.post(notice, Some(now))
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use nrr_ipc_client::ConnectionStatus;
    use nrr_shared::ipc::IpcOperationName;
    use serde_json::{json, Value};

    use crate::backend::BackendEvent;
    use crate::link::Link;
    use crate::screens::ScreenId;
    use crate::state::{AppState, NoticeLevel};
    use crate::testing::{texts_en, FakeService};

    const TITLE: &str = "Blocked while the app was closed";

    fn entry(id: i64, destination: &str) -> Value {
        json!({
            "id": id,
            "raised-at-unix-ms": 1,
            "destination": destination,
            "app": "",
            "reason": "route-unavailable",
            "attempts": 1
        })
    }

    /// Connect, then answer every job as the loop would, follow-ups included.
    fn connect(fake: &FakeService) -> AppState {
        let texts = texts_en();
        let mut app = AppState::new(ScreenId::Status, false);
        app.apply(BackendEvent::Link(Link::Connected), &texts, Instant::now());
        for _ in 0..4 {
            for job in app.outbox.take() {
                app.apply(BackendEvent::Reply(job(fake)), &texts, Instant::now());
            }
        }
        app
    }

    #[test]
    fn the_backlog_is_told_once_and_left_pending_on_connect() {
        let fake = FakeService::new(ConnectionStatus::Connected);
        fake.answer(
            IpcOperationName::BlockNoticeJournalList,
            json!({ "entries": [
                entry(3, "203.0.113.7"),
                entry(8, "203.0.113.7"),
                entry(5, "cdn.example")
            ] }),
        );
        fake.answer(
            IpcOperationName::BlockNoticeJournalAck,
            json!({ "acknowledged": 3 }),
        );

        let app = connect(&fake);

        let told: Vec<_> = app.notices.iter().filter(|n| n.title == TITLE).collect();
        assert_eq!(told.len(), 1, "{:?}", app.notices);
        assert_eq!(told[0].level, NoticeLevel::Warning);
        assert_eq!(
            told[0].body,
            "The service blocked 3 connections while NetRuleRouter was not open. \
             Destinations: 203.0.113.7, cdn.example."
        );
        assert!(fake
            .sent(IpcOperationName::BlockNoticeJournalAck)
            .is_empty());
    }

    #[test]
    fn an_empty_backlog_says_nothing_and_acknowledges_nothing() {
        let fake = FakeService::new(ConnectionStatus::Connected);
        fake.answer(
            IpcOperationName::BlockNoticeJournalList,
            json!({ "entries": [] }),
        );

        let app = connect(&fake);

        assert!(app.notices.iter().all(|n| n.title != TITLE));
        assert!(fake
            .sent(IpcOperationName::BlockNoticeJournalAck)
            .is_empty());
    }

    #[test]
    fn a_backlog_waits_for_the_user_to_dismiss_it_before_acknowledging() {
        let fake = FakeService::new(ConnectionStatus::Connected);
        fake.answer(
            IpcOperationName::BlockNoticeJournalList,
            json!({"entries":[entry(8, "203.0.113.7")]}),
        );
        fake.answer(
            IpcOperationName::BlockNoticeJournalAck,
            json!({"acknowledged":1}),
        );
        let mut app = connect(&fake);
        assert!(
            fake.sent(IpcOperationName::BlockNoticeJournalAck)
                .is_empty(),
            "closing the terminal before looking must leave the service journal intact"
        );
        let id = app
            .notices
            .iter()
            .find(|n| n.title == TITLE)
            .expect("backlog notice")
            .id;
        assert!(crate::feed::on_line(&mut app, &format!("x {id}")));
        for job in app.outbox.take() {
            app.apply(BackendEvent::Reply(job(&fake)), &texts_en(), Instant::now());
        }
        assert_eq!(
            fake.sent(IpcOperationName::BlockNoticeJournalAck),
            vec![json!({"through-id":8})]
        );
    }

    #[test]
    fn dismiss_all_acknowledges_only_the_backlog_presented_in_the_feed() {
        let fake = FakeService::new(ConnectionStatus::Connected);
        fake.answer(
            IpcOperationName::BlockNoticeJournalList,
            json!({"entries":[entry(8, "203.0.113.7")]}),
        );
        fake.answer(
            IpcOperationName::BlockNoticeJournalAck,
            json!({"acknowledged":1}),
        );
        let mut app = connect(&fake);
        assert!(fake
            .sent(IpcOperationName::BlockNoticeJournalAck)
            .is_empty());
        assert!(crate::feed::on_line(&mut app, "X"));
        for job in app.outbox.take() {
            app.apply(BackendEvent::Reply(job(&fake)), &texts_en(), Instant::now());
        }
        assert_eq!(
            fake.sent(IpcOperationName::BlockNoticeJournalAck),
            vec![json!({"through-id":8})],
            "a newer unseen journal row must survive"
        );
    }

    #[test]
    fn eviction_of_an_unread_backlog_does_not_acknowledge_it() {
        let fake = FakeService::new(ConnectionStatus::Connected);
        fake.answer(
            IpcOperationName::BlockNoticeJournalList,
            json!({"entries":[entry(8, "203.0.113.7")]}),
        );
        let mut app = connect(&fake);
        let backlog_id = app
            .notices
            .iter()
            .find(|n| n.title == TITLE)
            .expect("backlog notice")
            .id;
        for n in 0..300 {
            app.note_in_feed(NoticeLevel::Info, format!("new {n}"), String::new());
        }
        assert!(app.notices.iter().all(|n| n.id != backlog_id));
        assert!(crate::feed::on_line(&mut app, "X"));
        for job in app.outbox.take() {
            app.apply(BackendEvent::Reply(job(&fake)), &texts_en(), Instant::now());
        }
        assert!(
            fake.sent(IpcOperationName::BlockNoticeJournalAck)
                .is_empty(),
            "discarding an unread in-memory card must not consume the service journal"
        );
    }

    #[test]
    fn a_service_without_the_backlog_is_not_an_error_on_screen() {
        let fake = FakeService::new(ConnectionStatus::Connected);

        let app = connect(&fake);

        assert!(app.notices.iter().all(|n| n.title != TITLE));
        assert!(
            !app.block_backlog.loading,
            "a failed read does not wedge the next one"
        );
    }
}
