//! The reducer: folds one [`Action`] into the [`State`] and returns the [`Command`]s to run.

use std::time::Instant;

use super::action::{Action, Command, Key, OpenSpec, SyncNote};
use super::state::{
    AddressRow, DetailMode, FoundTx, Overlay, PassphrasePrompt, Phase, ReceiveKind, Screen, State,
    Wizard, WizardStep,
};
use crate::format;

pub fn reduce(state: &mut State, action: Action) -> Vec<Command> {
    match action {
        Action::Tick(now) => {
            state.now = now;
            state.ticks = state.ticks.wrapping_add(1);
            Vec::new()
        }
        Action::Resize(w, h) => {
            state.size = (w, h);
            Vec::new()
        }
        Action::Key(key) => on_key(state, key),
        Action::Paste(text) => on_paste(state, &text),
        Action::WalletOpened(info) => {
            state.sync.error = None;
            state.wallet = Some(info);
            state.wizard_backup = None;
            state.phase = Phase::Main;
            state.screen = Screen::Home;
            state.overlay = Overlay::None;
            vec![Command::Refresh]
        }
        Action::OpenFailed(message) => {
            state.phase = match (state.wizard_backup.take(), &state.phase) {
                (Some(mut wizard), _) => {
                    wizard.step = WizardStep::Ufvk;
                    wizard.error = Some(message);
                    Phase::Wizard(wizard)
                }
                (None, Phase::Loading(label)) if label.starts_with("Unlocking") => {
                    Phase::Passphrase(PassphrasePrompt {
                        input: String::new(),
                        error: Some(message),
                    })
                }
                _ => Phase::Fatal(message),
            };
            Vec::new()
        }
        Action::DataLoaded(data) => {
            state.balance = data.balance;
            state.txs = data.txs;
            state.addresses = data.addresses;
            clamp_selections(state);
            Vec::new()
        }
        Action::Sync(note, at) => {
            on_sync(state, note, at);
            Vec::new()
        }
        Action::Notice(message) => {
            state.set_notice(message);
            Vec::new()
        }
        Action::Copied(ok) => {
            state.set_notice(if ok {
                "copied to clipboard"
            } else {
                "clipboard copy failed"
            });
            Vec::new()
        }
        Action::Shutdown => {
            state.exit = true;
            Vec::new()
        }
    }
}

fn clamp_selections(state: &mut State) {
    state.tx_selected = state.tx_selected.min(state.txs.len().saturating_sub(1));
    state.addr_selected = state
        .addr_selected
        .min(state.addresses.len().saturating_sub(1));
}

fn on_sync(state: &mut State, note: SyncNote, at: Instant) {
    let sync = &mut state.sync;
    match note {
        SyncNote::SessionStarted {
            tip,
            birthday,
            total_outputs,
            scanned_outputs,
            scanned_blocks,
        } => {
            sync.birthday = Some(birthday);
            sync.tip = Some(tip);
            sync.outputs_total = total_outputs;
            sync.outputs_scanned = scanned_outputs;
            sync.blocks_scanned = scanned_blocks;
            sync.error = None;
            sync.next_launch = None;
            sync.progress_log.clear();
            sync.begin_session();
            sync.record_progress(at);
            sync.log(format!(
                "session started at tip {}, {} of {} outputs already scanned",
                format::group(u64::from(tip)),
                format::group(scanned_outputs),
                format::group(total_outputs),
            ));
        }
        SyncNote::ScanPlanUpdated { ranges } => sync.set_scan_plan(ranges),
        SyncNote::RangeScanned {
            start,
            end,
            outputs,
            duration,
        } => {
            sync.commit_batch(start, end);
            sync.outputs_scanned += outputs;
            sync.blocks_scanned += u64::from(end.saturating_sub(start));
            sync.batches_done += 1;
            sync.record_batch_rate(outputs, duration);
            sync.record_progress(at);
        }
        SyncNote::BatchScanStarted {
            start,
            end,
            outputs,
        } => sync.start_batch(start, end, outputs, at),
        SyncNote::BatchScanCompleted { start, end } => sync.finish_scanning_batch(start, end),
        SyncNote::BatchCommitStarted { start, end } => sync.start_committing_batch(start, end),
        SyncNote::TxDiscovered { txid, confirmed } => {
            sync.txs_found += 1;
            let status = if confirmed { "confirmed" } else { "pending" };
            sync.log(format!(
                "transaction {status}: {}",
                format::truncate_middle(&txid, 24)
            ));
            sync.last_found = Some(FoundTx {
                txid,
                confirmed,
                at,
            });
        }
        SyncNote::Reorg { reverted_to } => {
            sync.clear_live_batches();
            sync.clear_scan_plan();
            sync.log(format!(
                "reorg, wallet reverted to height {}",
                format::group(u64::from(reverted_to))
            ));
        }
        SyncNote::TipMoved { to } => {
            sync.tip = Some(to);
            sync.log(format!("new block {}", format::group(u64::from(to))));
        }
        SyncNote::Reconciled {
            scanned_outputs,
            scanned_blocks,
        } => {
            sync.outputs_scanned = scanned_outputs;
            sync.blocks_scanned = scanned_blocks;
            sync.progress_log.clear();
            sync.clear_live_batches();
            sync.clear_scan_plan();
            sync.record_progress(at);
            sync.log("event stream lagged, progress re-read from wallet".into());
        }
        SyncNote::Finished { blocks_scanned } => {
            sync.sessions_done += 1;
            sync.outputs_scanned = sync.outputs_total;
            sync.clear_live_batches();
            sync.error = None;
            sync.log(format!(
                "session finished, {} blocks scanned",
                format::group(blocks_scanned)
            ));
        }
        SyncNote::Failed(message) => {
            sync.log(format!("sync failed: {message}"));
            sync.error = Some(message);
        }
        SyncNote::Mode(mode) => {
            sync.mode = mode;
        }
        SyncNote::Auto(auto) => {
            sync.auto = auto;
            if !auto {
                sync.next_launch = None;
            }
        }
        SyncNote::Scheduled { at } => {
            sync.next_launch = Some(at);
        }
        SyncNote::Reset => {
            sync.reset_progress();
            sync.txs_found = 0;
            sync.last_found = None;
            sync.sessions_done = 0;
            sync.error = None;
            sync.log("rescan started from birthday".into());
        }
    }
}

fn on_paste(state: &mut State, text: &str) -> Vec<Command> {
    let cleaned: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    match &mut state.phase {
        Phase::Wizard(wizard) => {
            match wizard.step {
                WizardStep::Server => wizard.server.push_str(&cleaned),
                WizardStep::Ufvk => wizard.ufvk.push_str(&cleaned),
                WizardStep::Birthday => wizard
                    .birthday
                    .extend(cleaned.chars().filter(char::is_ascii_digit)),
                WizardStep::Passphrase => wizard.passphrase.push_str(text),
                WizardStep::Confirm => wizard.confirm.push_str(text),
            }
            wizard.error = None;
        }
        Phase::Passphrase(prompt) => prompt.input.push_str(text),
        Phase::Main => {
            if let Overlay::PqKeyImport { input, error } = &mut state.overlay {
                input.push_str(&cleaned);
                *error = None;
            }
        }
        _ => {}
    }
    Vec::new()
}

fn on_key(state: &mut State, key: Key) -> Vec<Command> {
    match &state.phase {
        Phase::Fatal(_) => {
            if matches!(key, Key::Char('q') | Key::Esc | Key::Enter | Key::CtrlC) {
                state.exit = true;
                return vec![Command::ForceQuit];
            }
            Vec::new()
        }
        Phase::Loading(_) => {
            if matches!(key, Key::CtrlC) {
                state.exit = true;
                return vec![Command::ForceQuit];
            }
            Vec::new()
        }
        Phase::ShuttingDown => {
            if matches!(key, Key::Char('q') | Key::CtrlC) {
                state.exit = true;
                return vec![Command::ForceQuit];
            }
            Vec::new()
        }
        Phase::Wizard(_) => wizard_key(state, key),
        Phase::Passphrase(_) => passphrase_key(state, key),
        Phase::Main => main_key(state, key),
    }
}

fn passphrase_key(state: &mut State, key: Key) -> Vec<Command> {
    let Phase::Passphrase(prompt) = &mut state.phase else {
        return Vec::new();
    };
    match key {
        Key::Char(c) => {
            prompt.input.push(c);
            prompt.error = None;
        }
        Key::Backspace => {
            prompt.input.pop();
        }
        Key::Enter => {
            if prompt.input.is_empty() {
                prompt.error = Some("enter the wallet passphrase".into());
                return Vec::new();
            }
            let passphrase = std::mem::take(&mut prompt.input);
            state.phase = Phase::Loading("Unlocking wallet".into());
            return vec![Command::Open(OpenSpec::Read {
                passphrase: Some(passphrase),
            })];
        }
        Key::Esc | Key::CtrlC => {
            state.exit = true;
            return vec![Command::ForceQuit];
        }
        _ => {}
    }
    Vec::new()
}

fn wizard_key(state: &mut State, key: Key) -> Vec<Command> {
    if matches!(key, Key::CtrlC) {
        state.exit = true;
        return vec![Command::ForceQuit];
    }
    let Phase::Wizard(wizard) = &mut state.phase else {
        return Vec::new();
    };
    match key {
        Key::Esc => {
            wizard.error = None;
            match wizard.step {
                WizardStep::Ufvk => {
                    state.exit = true;
                    return vec![Command::ForceQuit];
                }
                WizardStep::Server => wizard.step = WizardStep::Ufvk,
                WizardStep::Birthday => wizard.step = WizardStep::Server,
                WizardStep::Passphrase => wizard.step = WizardStep::Birthday,
                WizardStep::Confirm => {
                    wizard.confirm.clear();
                    wizard.step = WizardStep::Passphrase;
                }
            }
        }
        Key::Enter => return wizard_enter(state),
        Key::Backspace => {
            wizard.error = None;
            match wizard.step {
                WizardStep::Server => {
                    wizard.server.pop();
                }
                WizardStep::Ufvk => {
                    wizard.ufvk.pop();
                }
                WizardStep::Birthday => {
                    wizard.birthday.pop();
                }
                WizardStep::Passphrase => {
                    wizard.passphrase.pop();
                }
                WizardStep::Confirm => {
                    wizard.confirm.pop();
                }
            }
        }
        Key::Char(c) => {
            wizard.error = None;
            match wizard.step {
                WizardStep::Server => wizard.server.push(c),
                WizardStep::Ufvk => {
                    if !c.is_whitespace() {
                        wizard.ufvk.push(c)
                    }
                }
                WizardStep::Birthday => {
                    if c.is_ascii_digit() {
                        wizard.birthday.push(c)
                    }
                }
                WizardStep::Passphrase => wizard.passphrase.push(c),
                WizardStep::Confirm => wizard.confirm.push(c),
            }
        }
        _ => {}
    }
    Vec::new()
}

fn wizard_enter(state: &mut State) -> Vec<Command> {
    let Phase::Wizard(wizard) = &mut state.phase else {
        return Vec::new();
    };
    wizard.error = None;
    match wizard.step {
        WizardStep::Ufvk => {
            if wizard.ufvk.is_empty() {
                wizard.error = Some("paste a unified full viewing key".into());
            } else if let Some(network) = super::state::Network::from_ufvk(&wizard.ufvk) {
                if wizard.network != Some(network) && !wizard.server_from_flag {
                    wizard.server = network.default_server().to_string();
                }
                wizard.network = Some(network);
                wizard.step = WizardStep::Server;
            } else {
                wizard.error = Some(
                    "not a unified full viewing key: expected a prefix of uview1, uviewtest1, or uviewregtest1"
                        .into(),
                );
            }
        }
        WizardStep::Server => {
            if wizard.server.trim().is_empty() {
                wizard.error = Some("enter a server URL".into());
            } else {
                wizard.step = WizardStep::Birthday;
            }
        }
        WizardStep::Birthday => match wizard.birthday.parse::<u32>() {
            Ok(h) if h > 0 => wizard.step = WizardStep::Passphrase,
            _ => wizard.error = Some("enter the block height the key was created at".into()),
        },
        WizardStep::Passphrase => {
            if wizard.passphrase.is_empty() {
                return submit_wizard(state);
            }
            wizard.step = WizardStep::Confirm;
        }
        WizardStep::Confirm => {
            if wizard.confirm == wizard.passphrase {
                return submit_wizard(state);
            }
            wizard.passphrase.clear();
            wizard.confirm.clear();
            wizard.step = WizardStep::Passphrase;
            wizard.error = Some("passphrases did not match, enter it again".into());
        }
    }
    Vec::new()
}

fn submit_wizard(state: &mut State) -> Vec<Command> {
    let Phase::Wizard(wizard) = &state.phase else {
        return Vec::new();
    };
    let wizard: Wizard = wizard.clone();
    let Some(network) = wizard.network else {
        return Vec::new();
    };
    let birthday = wizard.birthday.parse::<u32>().unwrap_or(0);
    let spec = OpenSpec::Create {
        network,
        server: wizard.server.trim().to_string(),
        ufvk: wizard.ufvk.clone(),
        birthday,
        passphrase: (!wizard.passphrase.is_empty()).then(|| wizard.passphrase.clone()),
    };
    state.wizard_backup = Some(wizard);
    state.phase = Phase::Loading("Creating wallet".into());
    vec![Command::Open(spec)]
}

fn request_quit(state: &mut State) -> Vec<Command> {
    if state.quit_requested {
        state.exit = true;
        return vec![Command::ForceQuit];
    }
    state.quit_requested = true;
    state.phase = Phase::ShuttingDown;
    vec![Command::Quit]
}

/// Whether `text` has a prefix of a Revision 2 unified incoming viewing key.
fn is_incoming_viewing_key(text: &str) -> bool {
    ["uvi1", "uvitest1", "uviregtest1"]
        .iter()
        .any(|prefix| text.starts_with(prefix))
}

fn main_key(state: &mut State, key: Key) -> Vec<Command> {
    let is_text_field = matches!(state.overlay, Overlay::PqKeyImport { .. });
    if key == Key::CtrlC || (key == Key::Char('q') && !is_text_field) {
        return request_quit(state);
    }
    match state.overlay.clone() {
        Overlay::Help => {
            if matches!(key, Key::Esc | Key::Char('?')) {
                state.overlay = Overlay::None;
            }
            Vec::new()
        }
        Overlay::TxDetail { mode } => {
            match key {
                Key::Esc => {
                    state.overlay = Overlay::None;
                    state.detail_scroll = 0;
                }
                Key::Char('v') => {
                    state.overlay = Overlay::TxDetail {
                        mode: match mode {
                            DetailMode::InputsOutputs => DetailMode::WalletEvents,
                            DetailMode::WalletEvents => DetailMode::InputsOutputs,
                        },
                    };
                    state.detail_scroll = 0;
                }
                Key::Down | Key::Char('j') => {
                    state.detail_scroll = state.detail_scroll.saturating_add(1)
                }
                Key::Up | Key::Char('k') => {
                    state.detail_scroll = state.detail_scroll.saturating_sub(1)
                }
                Key::PageDown => state.detail_scroll = state.detail_scroll.saturating_add(10),
                Key::PageUp => state.detail_scroll = state.detail_scroll.saturating_sub(10),
                Key::Char('y') => {
                    if let Some(tx) = state.selected_tx() {
                        return vec![Command::Copy(tx.txid.clone())];
                    }
                }
                _ => {}
            }
            Vec::new()
        }
        Overlay::RescanConfirm => {
            match key {
                Key::Char('y') => {
                    state.overlay = Overlay::None;
                    return vec![Command::Rescan];
                }
                Key::Char('n') | Key::Esc => state.overlay = Overlay::None,
                _ => {}
            }
            Vec::new()
        }
        Overlay::AddressQr => {
            match key {
                Key::Esc => state.overlay = Overlay::None,
                Key::Char('y') => {
                    let address = state.selected_address().cloned();
                    return copy_address(state, address);
                }
                Key::Enter => {
                    let address = state.selected_address().cloned();
                    agree_to_show(state, address);
                }
                Key::Char('f') => state.show_other_form = !state.show_other_form,
                _ => {}
            }
            Vec::new()
        }
        Overlay::PqKeyImport { mut input, .. } => {
            match key {
                Key::Esc => {
                    state.overlay = Overlay::None;
                    return Vec::new();
                }
                Key::Enter if !is_incoming_viewing_key(&input) => {
                    state.overlay = Overlay::PqKeyImport {
                        input,
                        error: Some(
                            "not a post-quantum transparent viewing key: expected a prefix of uvi1, uvitest1, or uviregtest1"
                                .into(),
                        ),
                    };
                    return Vec::new();
                }
                Key::Enter => {
                    state.overlay = Overlay::None;
                    return vec![Command::ImportPqViewingKey(input)];
                }
                Key::Backspace => {
                    input.pop();
                }
                Key::Char(c) if !c.is_whitespace() => input.push(c),
                _ => {}
            }
            state.overlay = Overlay::PqKeyImport { input, error: None };
            Vec::new()
        }
        Overlay::ThemePicker { original } => {
            let count = crate::theme::THEMES.len();
            match key {
                Key::Down | Key::Char('j') => state.theme = (state.theme + 1) % count,
                Key::Up | Key::Char('k') => state.theme = (state.theme + count - 1) % count,
                Key::Home | Key::Char('g') => state.theme = 0,
                Key::End | Key::Char('G') => state.theme = count - 1,
                Key::Enter => {
                    state.overlay = Overlay::None;
                    let def = &crate::theme::THEMES[state.theme];
                    state.set_notice(format!("theme set to {}", def.name));
                    return vec![Command::SaveTheme(def.id)];
                }
                Key::Esc => {
                    state.theme = original;
                    state.overlay = Overlay::None;
                }
                _ => {}
            }
            Vec::new()
        }
        Overlay::None => screen_key(state, key),
    }
}

fn screen_key(state: &mut State, key: Key) -> Vec<Command> {
    match key {
        Key::Char('?') => {
            state.overlay = Overlay::Help;
            return Vec::new();
        }
        Key::Char('c') => {
            state.overlay = Overlay::ThemePicker {
                original: state.theme,
            };
            return Vec::new();
        }
        // each tab's key is its first letter, and works from every screen
        Key::Char('h') => {
            state.screen = Screen::Home;
            return Vec::new();
        }
        Key::Char('t') => {
            state.screen = Screen::Transactions;
            return Vec::new();
        }
        Key::Char('r') => {
            state.screen = Screen::Receive;
            return Vec::new();
        }
        Key::Char('a') => {
            state.screen = Screen::Addresses;
            return Vec::new();
        }
        Key::Char('s') => {
            state.screen = Screen::Sync;
            return Vec::new();
        }
        Key::Esc => {
            state.screen = Screen::Home;
            return Vec::new();
        }
        _ => {}
    }
    match state.screen {
        // Home's recent transactions are the same list, so they move and open the same way
        Screen::Home | Screen::Transactions => {
            let len = state.txs.len();
            move_selection(&mut state.tx_selected, len, key, state.size.1);
            if matches!(key, Key::Enter) && len > 0 {
                state.overlay = Overlay::TxDetail {
                    mode: DetailMode::InputsOutputs,
                };
                state.detail_scroll = 0;
            }
            Vec::new()
        }
        Screen::Receive => match key {
            Key::Char('v') => {
                state.receive_kind = state.receive_kind.next();
                Vec::new()
            }
            Key::Char('n') => new_address(state, state.receive_kind),
            Key::Char('y') => {
                let address = state.receive_address().cloned();
                copy_address(state, address)
            }
            Key::Enter => {
                let address = state.receive_address().cloned();
                agree_to_show(state, address);
                Vec::new()
            }
            Key::Char('f') => {
                state.show_other_form = !state.show_other_form;
                Vec::new()
            }
            _ => Vec::new(),
        },
        Screen::Addresses => {
            let len = state.addresses.len();
            move_selection(&mut state.addr_selected, len, key, state.size.1);
            match key {
                Key::Enter if len > 0 => {
                    state.overlay = Overlay::AddressQr;
                    Vec::new()
                }
                Key::Char('f') => {
                    state.show_other_form = !state.show_other_form;
                    Vec::new()
                }
                Key::Char('n') => {
                    let kind = state
                        .selected_address()
                        .map_or(ReceiveKind::Unified, |a| a.kind.receive_kind());
                    new_address(state, kind)
                }
                Key::Char('y') => {
                    let address = state.selected_address().cloned();
                    copy_address(state, address)
                }
                _ => Vec::new(),
            }
        }
        Screen::Sync => match key {
            Key::Char('p') => match state.sync.p_pauses() {
                Some(true) => vec![Command::PauseSync],
                Some(false) => vec![Command::ResumeSync],
                None => Vec::new(),
            },
            Key::Char('m') => {
                state.sync_map = !state.sync_map;
                Vec::new()
            }
            Key::Char('R') => {
                state.overlay = Overlay::RescanConfirm;
                Vec::new()
            }
            _ => Vec::new(),
        },
    }
}

fn copy_address(state: &mut State, address: Option<AddressRow>) -> Vec<Command> {
    match address {
        Some(a) if state.needs_agreement(&a) => {
            state.set_notice("not copied: the address is hidden until you agree, press Enter");
            Vec::new()
        }
        Some(a) => vec![Command::Copy(state.address_form(&a).to_string())],
        None => Vec::new(),
    }
}

fn agree_to_show(state: &mut State, address: Option<AddressRow>) {
    if address.is_some_and(|a| state.needs_agreement(&a)) {
        state.pq_linking_agreed = true;
    }
}

fn new_address(state: &mut State, kind: ReceiveKind) -> Vec<Command> {
    match kind {
        ReceiveKind::Transparent => return vec![Command::NewTransparentAddress],
        // The viewing key of the wallet cannot derive a post-quantum transparent address.
        ReceiveKind::PqTransparent => {
            state.overlay = Overlay::PqKeyImport {
                input: String::new(),
                error: None,
            };
            return Vec::new();
        }
        ReceiveKind::Unified => {}
    }
    // A new address has no Sapling receiver, because the Sapling pool closes to deposits at NU8.
    if state.has_orchard() {
        vec![Command::NewUnifiedAddress]
    } else {
        state.set_notice("no new address: this wallet has no orchard key");
        Vec::new()
    }
}

/// Moves a list cursor. `rows` is the terminal height, used for page jumps.
fn move_selection(selected: &mut usize, len: usize, key: Key, rows: u16) {
    if len == 0 {
        *selected = 0;
        return;
    }
    let last = len - 1;
    let page = usize::from(rows.saturating_sub(6).max(1));
    *selected = match key {
        Key::Down | Key::Char('j') => (*selected + 1).min(last),
        Key::Up | Key::Char('k') => selected.saturating_sub(1),
        Key::PageDown => (*selected + page).min(last),
        Key::PageUp => selected.saturating_sub(page),
        Key::Home | Key::Char('g') => 0,
        Key::End | Key::Char('G') => last,
        _ => *selected,
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::state::{
        AddressKind, AddressRow, ChainRange, Network, RangePriority, Stage, SyncMode, TxKind,
        TxRow, TxStatus, WalletData, WalletInfo,
    };
    use std::time::Duration;

    fn now() -> Instant {
        Instant::now()
    }

    fn main_state() -> State {
        let mut s = State::new(Phase::Main, now());
        s.wallet = Some(WalletInfo {
            network: Network::Mainnet,
            wallet_name: "w.dat".into(),
            wallet_path: "/tmp/w.dat".into(),
            birthday: 100,
            server: "https://zec.rocks:443".into(),
            has_orchard: true,
        });
        s
    }

    fn tx(i: u32) -> TxRow {
        TxRow {
            txid: format!("txid{i}"),
            datetime: 1_700_000_000 + i,
            height: 1000 + i,
            status: TxStatus::Confirmed(1000 + i),
            kind: TxKind::Received,
            value: 1000,
            fee: None,
            inputs: Vec::new(),
            outputs: Vec::new(),
            wallet_events: Vec::new(),
        }
    }

    fn keys(state: &mut State, keys: &[Key]) -> Vec<Command> {
        keys.iter()
            .flat_map(|k| reduce(state, Action::Key(*k)))
            .collect()
    }

    #[test]
    fn screen_keys_navigate_and_esc_returns_to_overview() {
        let mut s = main_state();
        keys(&mut s, &[Key::Char('t')]);
        assert_eq!(s.screen, Screen::Transactions);
        keys(&mut s, &[Key::Char('s')]);
        assert_eq!(s.screen, Screen::Sync);
        keys(&mut s, &[Key::Esc]);
        assert_eq!(s.screen, Screen::Home);
        assert!(!s.exit);
        keys(&mut s, &[Key::Char('r'), Key::Char('t')]);
        assert_eq!(
            s.screen,
            Screen::Transactions,
            "t switches tabs even from Receive"
        );
        keys(&mut s, &[Key::Char('s'), Key::Char('r')]);
        assert_eq!(s.screen, Screen::Receive, "r switches tabs even from Sync");
        keys(&mut s, &[Key::Char('h')]);
        assert_eq!(s.screen, Screen::Home);
    }

    #[test]
    fn q_quits_once_and_forces_on_second_press() {
        let mut s = main_state();
        let cmds = keys(&mut s, &[Key::Char('q')]);
        assert_eq!(cmds, vec![Command::Quit]);
        assert_eq!(s.phase, Phase::ShuttingDown);
        assert!(!s.exit);
        let cmds = keys(&mut s, &[Key::Char('q')]);
        assert_eq!(cmds, vec![Command::ForceQuit]);
        assert!(s.exit);
    }

    #[test]
    fn shutdown_from_backend_exits() {
        let mut s = main_state();
        keys(&mut s, &[Key::Char('q')]);
        reduce(&mut s, Action::Shutdown);
        assert!(s.exit);
    }

    #[test]
    fn help_opens_and_closes_with_esc() {
        let mut s = main_state();
        keys(&mut s, &[Key::Char('?')]);
        assert_eq!(s.overlay, Overlay::Help);
        keys(&mut s, &[Key::Char('t')]);
        assert_eq!(s.screen, Screen::Home, "keys are swallowed under help");
        keys(&mut s, &[Key::Esc]);
        assert_eq!(s.overlay, Overlay::None);
    }

    #[test]
    fn transaction_list_selection_and_detail() {
        let mut s = main_state();
        reduce(
            &mut s,
            Action::DataLoaded(WalletData {
                txs: (0..5).map(tx).collect(),
                ..Default::default()
            }),
        );
        keys(
            &mut s,
            &[
                Key::Char('t'),
                Key::Char('j'),
                Key::Char('j'),
                Key::Char('k'),
            ],
        );
        assert_eq!(s.tx_selected, 1);
        keys(&mut s, &[Key::Char('G')]);
        assert_eq!(s.tx_selected, 4);
        keys(&mut s, &[Key::Char('j')]);
        assert_eq!(s.tx_selected, 4, "clamped at the end");
        keys(&mut s, &[Key::Enter]);
        assert_eq!(
            s.overlay,
            Overlay::TxDetail {
                mode: DetailMode::InputsOutputs
            }
        );
        keys(&mut s, &[Key::Char('v')]);
        assert_eq!(
            s.overlay,
            Overlay::TxDetail {
                mode: DetailMode::WalletEvents
            }
        );
        keys(&mut s, &[Key::Esc]);
        assert_eq!(s.overlay, Overlay::None);
        assert_eq!(s.screen, Screen::Transactions, "esc closes the detail only");
    }

    #[test]
    fn data_reload_clamps_selection() {
        let mut s = main_state();
        reduce(
            &mut s,
            Action::DataLoaded(WalletData {
                txs: (0..5).map(tx).collect(),
                ..Default::default()
            }),
        );
        s.tx_selected = 4;
        reduce(
            &mut s,
            Action::DataLoaded(WalletData {
                txs: (0..2).map(tx).collect(),
                ..Default::default()
            }),
        );
        assert_eq!(s.tx_selected, 1);
    }

    #[test]
    fn receive_screen_toggles_kind_and_derives_addresses() {
        let mut s = main_state();
        keys(&mut s, &[Key::Char('r')]);
        assert_eq!(s.screen, Screen::Receive);
        let cmds = keys(&mut s, &[Key::Char('n')]);
        assert_eq!(cmds, vec![Command::NewUnifiedAddress]);
        assert_eq!(s.overlay, Overlay::None);
        keys(&mut s, &[Key::Char('v')]);
        assert_eq!(s.receive_kind, ReceiveKind::Transparent);
        let cmds = keys(&mut s, &[Key::Char('n')]);
        assert_eq!(cmds, vec![Command::NewTransparentAddress]);
    }

    #[test]
    fn post_quantum_view_imports_a_viewing_key() {
        let mut s = main_state();
        keys(&mut s, &[Key::Char('r'), Key::Char('v'), Key::Char('v')]);
        assert_eq!(s.receive_kind, ReceiveKind::PqTransparent);
        assert!(keys(&mut s, &[Key::Char('n')]).is_empty());

        reduce(&mut s, Action::Paste("uview1q".into()));
        assert!(keys(&mut s, &[Key::Enter]).is_empty());
        assert!(matches!(
            s.overlay,
            Overlay::PqKeyImport { error: Some(_), .. }
        ));

        keys(&mut s, &[Key::Esc, Key::Char('n')]);
        reduce(&mut s, Action::Paste("uvi1 ab\nc".into()));
        // a letter of the key, not the command to quit
        let cmds = keys(&mut s, &[Key::Char('q'), Key::Enter]);
        assert_eq!(cmds, vec![Command::ImportPqViewingKey("uvi1abcq".into())]);
        assert_eq!(s.overlay, Overlay::None);
        keys(&mut s, &[Key::Char('v')]);
        assert_eq!(s.receive_kind, ReceiveKind::Unified);
    }

    #[test]
    fn other_form_is_copied_only_for_an_address_that_has_one() {
        let shielded = AddressRow {
            kind: AddressKind::Unified {
                orchard: true,
                sapling: false,
                transparent: false,
            },
            index: 0,
            address: "zu1new".into(),
            other_form: Some("u1old".into()),
            received: 0,
        };
        let post_quantum = AddressRow {
            kind: AddressKind::PqTransparent {
                used: false,
                scanned: true,
            },
            address: "tu1pq".into(),
            other_form: None,
            ..shielded.clone()
        };
        let mut s = main_state();
        s.addresses = vec![shielded, post_quantum];
        s.pq_linking_agreed = true;
        let copied = |address: &str| vec![Command::Copy(address.into())];

        let press = [Key::Char('r'), Key::Char('y')];
        assert_eq!(keys(&mut s, &press), copied("zu1new"));
        assert_eq!(
            keys(&mut s, &[Key::Char('f'), Key::Char('y')]),
            copied("u1old")
        );
        // the list and its QR view use the same form
        assert_eq!(
            keys(&mut s, &[Key::Char('a'), Key::Char('y')]),
            copied("u1old")
        );
        assert_eq!(
            keys(&mut s, &[Key::Enter, Key::Char('f'), Key::Char('y')]),
            copied("zu1new")
        );

        s.show_other_form = true;
        assert_eq!(
            keys(&mut s, &[Key::Esc, Key::Char('j'), Key::Char('y')]),
            copied("tu1pq")
        );
    }

    #[test]
    fn post_quantum_address_is_hidden_until_the_user_agrees() {
        let row = |index| AddressRow {
            kind: AddressKind::PqTransparent {
                used: false,
                scanned: true,
            },
            index,
            address: format!("tu1{index}"),
            other_form: None,
            received: 0,
        };
        let copied = vec![Command::Copy("tu10".into())];

        let mut s = main_state();
        s.addresses = vec![row(0), row(1)];
        s.receive_kind = ReceiveKind::PqTransparent;
        assert!(keys(&mut s, &[Key::Char('r'), Key::Char('y')]).is_empty());
        assert_eq!(keys(&mut s, &[Key::Enter, Key::Char('y')]), copied);

        let mut s = main_state();
        s.addresses = vec![row(0)];
        assert!(keys(&mut s, &[Key::Char('a'), Key::Char('y')]).is_empty());
        assert!(keys(&mut s, &[Key::Enter, Key::Char('y')]).is_empty());
        assert_eq!(keys(&mut s, &[Key::Enter, Key::Char('y')]), copied);
    }

    #[test]
    fn sapling_only_wallet_derives_no_unified_address() {
        let mut s = main_state();
        s.wallet.as_mut().unwrap().has_orchard = false;
        keys(&mut s, &[Key::Char('r')]);
        let cmds = keys(&mut s, &[Key::Char('n')]);
        assert!(cmds.is_empty());
        assert_eq!(
            s.notice_text(),
            Some("no new address: this wallet has no orchard key")
        );
    }

    #[test]
    fn receive_address_is_newest_of_kind() {
        let mut s = main_state();
        let row = |kind, index| AddressRow {
            kind,
            index,
            address: format!("addr{index}"),
            other_form: None,
            received: 0,
        };
        let unified = |i| {
            row(
                AddressKind::Unified {
                    orchard: true,
                    sapling: true,
                    transparent: false,
                },
                i,
            )
        };
        s.addresses = vec![
            unified(0),
            unified(2),
            unified(1),
            row(
                AddressKind::Transparent {
                    scope: "External".into(),
                },
                0,
            ),
            row(
                AddressKind::Transparent {
                    scope: "Internal".into(),
                },
                7,
            ),
        ];
        assert_eq!(s.receive_address().unwrap().index, 2);
        s.receive_kind = ReceiveKind::Transparent;
        assert_eq!(s.receive_address().unwrap().index, 0);
        s.screen = Screen::Receive;
        let cmds = keys(&mut s, &[Key::Char('y')]);
        assert_eq!(cmds, vec![Command::Copy("addr0".into())]);
    }

    #[test]
    fn sync_screen_pause_resume_and_rescan() {
        let mut s = main_state();
        keys(&mut s, &[Key::Char('s')]);
        s.sync.mode = SyncMode::Running;
        assert_eq!(keys(&mut s, &[Key::Char('p')]), vec![Command::PauseSync]);
        s.sync.mode = SyncMode::Paused;
        assert_eq!(keys(&mut s, &[Key::Char('p')]), vec![Command::ResumeSync]);
        s.sync.mode = SyncMode::NotRunning;
        s.sync.auto = false;
        assert_eq!(keys(&mut s, &[Key::Char('p')]), vec![Command::ResumeSync]);
        keys(&mut s, &[Key::Char('R')]);
        assert_eq!(s.overlay, Overlay::RescanConfirm);
        assert!(keys(&mut s, &[Key::Char('n')]).is_empty());
        keys(&mut s, &[Key::Char('R')]);
        assert_eq!(keys(&mut s, &[Key::Char('y')]), vec![Command::Rescan]);
        assert_eq!(s.overlay, Overlay::None);
        assert!(keys(&mut s, &[Key::Char('m')]).is_empty());
        assert!(s.sync_map);
        keys(&mut s, &[Key::Char('m')]);
        assert!(!s.sync_map);
    }

    #[test]
    fn sync_progress_and_eta() {
        let mut s = main_state();
        let t0 = now();
        reduce(
            &mut s,
            Action::Sync(
                SyncNote::SessionStarted {
                    tip: 2_000_000,
                    birthday: 1,
                    total_outputs: 1000,
                    scanned_outputs: 100,
                    scanned_blocks: 5,
                },
                t0,
            ),
        );
        assert!((s.sync.fraction() - 0.1).abs() < 1e-9);
        assert_eq!(s.sync.tip, Some(2_000_000));
        reduce(
            &mut s,
            Action::Sync(
                SyncNote::ScanPlanUpdated {
                    ranges: vec![ChainRange {
                        start: 1,
                        end: 1_000_000,
                        priority: RangePriority::Historic,
                    }],
                },
                t0,
            ),
        );
        assert_eq!(s.sync.stage(100, 200), Some(Stage::NotYet));
        assert_eq!(s.sync.stage(1_000_000, 1_000_100), None, "outside the plan");
        reduce(
            &mut s,
            Action::Sync(
                SyncNote::RangeScanned {
                    start: 10,
                    end: 20,
                    outputs: 400,
                    duration: Duration::from_secs(2),
                },
                t0 + Duration::from_secs(2),
            ),
        );
        assert!((s.sync.fraction() - 0.5).abs() < 1e-9);
        assert_eq!(s.sync.blocks_scanned, 15);
        let eta = s.sync.eta_secs().expect("rate known after two samples");
        assert!((2..=3).contains(&eta), "500 left at 200/s, got {eta}");
        let t1 = t0 + Duration::from_secs(2);
        reduce(
            &mut s,
            Action::Sync(
                SyncNote::BatchScanStarted {
                    start: 21,
                    end: 30,
                    outputs: 200,
                },
                t1,
            ),
        );
        assert_eq!(
            s.sync.stage(0, 1_000),
            Some(Stage::Live),
            "a live batch shows in any stretch that holds it"
        );
        assert!(s.sync.is_projecting(t1 + Duration::from_millis(500)));
        assert!((s.sync.displayed_fraction(t1 + Duration::from_millis(500)) - 0.6).abs() < 1e-9);
        reduce(
            &mut s,
            Action::Sync(
                SyncNote::BatchScanCompleted { start: 21, end: 30 },
                t1 + Duration::from_secs(1),
            ),
        );
        assert!((s.sync.displayed_fraction(t1 + Duration::from_secs(1)) - 0.7).abs() < 1e-9);
        reduce(
            &mut s,
            Action::Sync(
                SyncNote::RangeScanned {
                    start: 21,
                    end: 30,
                    outputs: 200,
                    duration: Duration::from_secs(1),
                },
                t1 + Duration::from_secs(1),
            ),
        );
        assert_eq!(s.sync.active_batches(), 0);
        assert!((s.sync.fraction() - 0.7).abs() < 1e-9);
        reduce(
            &mut s,
            Action::Sync(SyncNote::Finished { blocks_scanned: 20 }, t0),
        );
        assert!((s.sync.fraction() - 1.0).abs() < 1e-9);
        assert_eq!(s.sync.sessions_done, 1);
        reduce(&mut s, Action::Sync(SyncNote::Reset, t0));
        assert_eq!(s.sync.outputs_scanned, 0);
        assert_eq!(s.sync.sessions_done, 0);
        assert!(s.sync.chain_ranges.is_empty());
    }

    #[test]
    fn sync_label_reflects_state() {
        let mut s = main_state();
        assert_eq!(s.sync.label(), "starting sync");
        s.sync.mode = SyncMode::Running;
        s.sync.outputs_total = 10;
        s.sync.outputs_scanned = 5;
        assert_eq!(s.sync.label(), "syncing 50%");
        s.sync.mode = SyncMode::NotRunning;
        s.sync.sessions_done = 1;
        s.sync.next_launch = Some(now() + Duration::from_secs(20));
        assert_eq!(
            s.sync.label(),
            "up to date",
            "no countdown to the next check"
        );
        s.sync.auto = false;
        assert_eq!(s.sync.label(), "sync paused");
        s.sync.auto = true;
        s.sync.error = Some("boom".into());
        assert_eq!(s.sync.label(), "sync failed");
    }

    #[test]
    fn network_is_read_from_the_key_prefix() {
        assert_eq!(Network::from_ufvk("uview1abc"), Some(Network::Mainnet));
        assert_eq!(Network::from_ufvk("uviewtest1abc"), Some(Network::Testnet));
        assert_eq!(
            Network::from_ufvk("uviewregtest1abc"),
            Some(Network::Regtest)
        );
        assert_eq!(Network::from_ufvk("u1abc"), None);
        assert_eq!(Network::from_ufvk("uviewx1"), None);
    }

    #[test]
    fn a_server_flag_survives_network_detection() {
        let mut s = State::new(
            Phase::Wizard(Wizard::new(Some("https://my.node:443".into()))),
            now(),
        );
        reduce(&mut s, Action::Paste("uviewregtest1abc".into()));
        keys(&mut s, &[Key::Enter]);
        let Phase::Wizard(w) = &s.phase else { panic!() };
        assert_eq!(w.network, Some(Network::Regtest));
        assert_eq!(w.server, "https://my.node:443");
    }

    #[test]
    fn wizard_walks_through_and_submits() {
        let mut s = State::new(Phase::Wizard(Wizard::new(None)), now());
        let Phase::Wizard(w) = &s.phase else { panic!() };
        assert_eq!(w.step, WizardStep::Ufvk, "the key comes first");
        // something that is not a viewing key is rejected
        reduce(&mut s, Action::Paste("u1notakey".into()));
        keys(&mut s, &[Key::Enter]);
        let Phase::Wizard(w) = &s.phase else { panic!() };
        assert_eq!(w.step, WizardStep::Ufvk);
        assert!(w.error.as_deref().unwrap().contains("uviewtest1"));
        // clear and paste a testnet key: the network and the default server follow
        for _ in 0..20 {
            keys(&mut s, &[Key::Backspace]);
        }
        reduce(&mut s, Action::Paste("uviewtest1xyz".into()));
        keys(&mut s, &[Key::Enter]);
        let Phase::Wizard(w) = &s.phase else { panic!() };
        assert_eq!(w.step, WizardStep::Server);
        assert_eq!(w.network, Some(Network::Testnet));
        assert_eq!(w.server, Network::Testnet.default_server());
        keys(&mut s, &[Key::Enter]);
        // birthday: letters ignored, zero rejected
        keys(&mut s, &[Key::Char('a'), Key::Char('0'), Key::Enter]);
        let Phase::Wizard(w) = &s.phase else { panic!() };
        assert_eq!(w.step, WizardStep::Birthday);
        keys(
            &mut s,
            &[Key::Backspace, Key::Char('4'), Key::Char('2'), Key::Enter],
        );
        let Phase::Wizard(w) = &s.phase else { panic!() };
        assert_eq!(w.step, WizardStep::Passphrase);
        // passphrase mismatch bounces back
        keys(
            &mut s,
            &[Key::Char('a'), Key::Enter, Key::Char('b'), Key::Enter],
        );
        let Phase::Wizard(w) = &s.phase else { panic!() };
        assert_eq!(w.step, WizardStep::Passphrase);
        assert!(w.error.is_some());
        assert!(w.passphrase.is_empty());
        // matching passphrase submits
        let cmds = keys(
            &mut s,
            &[Key::Char('p'), Key::Enter, Key::Char('p'), Key::Enter],
        );
        assert_eq!(
            cmds,
            vec![Command::Open(OpenSpec::Create {
                network: Network::Testnet,
                server: Network::Testnet.default_server().into(),
                ufvk: "uviewtest1xyz".into(),
                birthday: 42,
                passphrase: Some("p".into()),
            })]
        );
        assert!(matches!(s.phase, Phase::Loading(_)));
        // failure returns to the key step with the message
        reduce(&mut s, Action::OpenFailed("bad key".into()));
        let Phase::Wizard(w) = &s.phase else { panic!() };
        assert_eq!(w.step, WizardStep::Ufvk);
        assert_eq!(w.error.as_deref(), Some("bad key"));
        assert_eq!(w.birthday, "42", "other fields survive");
    }

    #[test]
    fn wizard_esc_on_first_step_exits() {
        let mut s = State::new(Phase::Wizard(Wizard::new(None)), now());
        reduce(&mut s, Action::Paste("uview1abc".into()));
        keys(&mut s, &[Key::Enter, Key::Esc]);
        assert!(!s.exit);
        keys(&mut s, &[Key::Esc]);
        assert!(s.exit);
    }

    #[test]
    fn passphrase_prompt_submits_and_retries() {
        let mut s = State::new(
            Phase::Passphrase(PassphrasePrompt {
                input: String::new(),
                error: None,
            }),
            now(),
        );
        keys(&mut s, &[Key::Enter]);
        let Phase::Passphrase(p) = &s.phase else {
            panic!()
        };
        assert!(p.error.is_some());
        let cmds = keys(&mut s, &[Key::Char('x'), Key::Enter]);
        assert_eq!(
            cmds,
            vec![Command::Open(OpenSpec::Read {
                passphrase: Some("x".into())
            })]
        );
        reduce(&mut s, Action::OpenFailed("wrong passphrase".into()));
        let Phase::Passphrase(p) = &s.phase else {
            panic!()
        };
        assert_eq!(p.error.as_deref(), Some("wrong passphrase"));
        assert!(p.input.is_empty());
    }

    #[test]
    fn open_failure_without_prompt_is_fatal() {
        let mut s = State::new(Phase::Loading("Opening wallet".into()), now());
        reduce(&mut s, Action::OpenFailed("boom".into()));
        assert_eq!(s.phase, Phase::Fatal("boom".into()));
        let cmds = keys(&mut s, &[Key::Char('q')]);
        assert_eq!(cmds, vec![Command::ForceQuit]);
        assert!(s.exit);
    }

    #[test]
    fn wallet_opened_enters_main_and_refreshes() {
        let mut s = State::new(Phase::Loading("Opening wallet".into()), now());
        let cmds = reduce(&mut s, Action::WalletOpened(main_state().wallet.unwrap()));
        assert_eq!(cmds, vec![Command::Refresh]);
        assert_eq!(s.phase, Phase::Main);
    }

    #[test]
    fn theme_picker_previews_keeps_and_reverts() {
        use crate::theme::{THEMES, index_of};
        let mut s = main_state();
        let start = index_of("gruvbox-dark").unwrap();
        s.theme = start;

        keys(&mut s, &[Key::Char('c')]);
        assert_eq!(s.overlay, Overlay::ThemePicker { original: start });
        keys(&mut s, &[Key::Char('j')]);
        assert_eq!(s.theme, (start + 1) % THEMES.len(), "moving previews live");
        keys(&mut s, &[Key::Esc]);
        assert_eq!(
            s.theme, start,
            "Esc restores the theme the picker opened with"
        );
        assert_eq!(s.overlay, Overlay::None);

        keys(&mut s, &[Key::Char('c'), Key::Char('g')]);
        assert_eq!(s.theme, 0);
        keys(&mut s, &[Key::Char('k')]);
        assert_eq!(s.theme, THEMES.len() - 1, "moving up from the top wraps");
        let cmds = keys(&mut s, &[Key::Enter]);
        assert_eq!(cmds, vec![Command::SaveTheme(THEMES[THEMES.len() - 1].id)]);
        assert_eq!(
            s.theme,
            THEMES.len() - 1,
            "Enter keeps the highlighted theme"
        );
        assert!(
            s.notice_text()
                .unwrap()
                .contains(THEMES[THEMES.len() - 1].name)
        );
    }

    #[test]
    fn notices_expire() {
        let mut s = main_state();
        reduce(&mut s, Action::Copied(true));
        assert_eq!(s.notice_text(), Some("copied to clipboard"));
        let later = s.now + Duration::from_secs(10);
        reduce(&mut s, Action::Tick(later));
        assert_eq!(s.notice_text(), None);
    }
}
