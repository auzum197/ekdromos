//! Renders every phase, screen, and overlay into an in-memory backend. Catches layout panics
//! and checks that the words a user relies on actually appear.

use std::time::Instant;

use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::style::Color;

use super::view;
use crate::app::{
    AddressKind, AddressRow, ChainRange, DetailMode, InputRow, Network, OutputRole, OutputRow,
    Overlay, PassphrasePrompt, Phase, Pool, RangePriority, ReceiveKind, Screen, SpendState, State,
    SyncMode, TxKind, TxRow, TxStatus, WalletEventRow, WalletInfo, Wizard, WizardStep,
};
use crate::theme::{ColorDepth, THEMES, index_of};

fn draw(state: &State, width: u16, height: u16) -> Buffer {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal.draw(|frame| view(frame, state)).unwrap();
    terminal.backend().buffer().clone()
}

fn render(state: &State, width: u16, height: u16) -> String {
    let buffer = draw(state, width, height);
    let mut out = String::new();
    for y in 0..buffer.area.height {
        for x in 0..buffer.area.width {
            out.push_str(buffer[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn populated() -> State {
    let mut s = State::new(Phase::Main, Instant::now());
    s.size = (100, 40);
    s.wallet = Some(WalletInfo {
        network: Network::Mainnet,
        wallet_name: "watchonly-tui.dat".into(),
        wallet_path: "/tmp/watchonly-tui.dat".into(),
        birthday: 2_500_000,
        server: "https://zec.rocks:443".into(),
        has_orchard: true,
    });
    s.balance.orchard.confirmed = 150_000_000;
    s.balance.ironwood.confirmed = 30_000;
    s.balance.sapling.pending = 25_000;
    s.sync.tip = Some(2_600_000);
    s.sync.mode = SyncMode::Running;
    s.sync.outputs_total = 1000;
    s.sync.outputs_scanned = 250;
    s.sync.log("session started".into());
    s.txs = vec![
        TxRow {
            txid: "ab".repeat(32),
            datetime: 1_700_000_000,
            height: 2_599_990,
            status: TxStatus::Confirmed(2_599_990),
            kind: TxKind::Received,
            value: 150_000_000,
            fee: None,
            inputs: Vec::new(),
            outputs: vec![OutputRow {
                pool: Pool::Orchard,
                role: OutputRole::Received,
                value: 150_000_000,
                index: 0,
                address: None,
                memo: Some("thanks for the coffee\nsecond line".into()),
                spend: SpendState::Unspent,
                scope: Some("External".into()),
            }],
            wallet_events: vec![WalletEventRow {
                kind: "received".into(),
                value: 150_000_000,
                recipient: None,
                pool_received: Some("Orchard".into()),
                memos: vec!["thanks for the coffee".into()],
            }],
        },
        TxRow {
            txid: "cd".repeat(32),
            datetime: 1_700_100_000,
            height: 2_600_001,
            status: TxStatus::Pending,
            kind: TxKind::Sent,
            value: 10_000,
            fee: Some(10_000),
            inputs: vec![InputRow {
                pool: Pool::Ironwood,
                value: 20_000,
                source_txid: "ab".repeat(32),
                output_index: 3,
                memo: Some("spent note memo".into()),
                pending: false,
            }],
            outputs: vec![OutputRow {
                pool: Pool::Sapling,
                role: OutputRole::Sent,
                value: 10_000,
                index: 1,
                address: Some("u1".to_string() + &"x".repeat(140)),
                memo: None,
                spend: SpendState::Unspent,
                scope: Some("External".into()),
            }],
            wallet_events: Vec::new(),
        },
    ];
    s.addresses = vec![
        AddressRow {
            kind: AddressKind::Unified {
                orchard: true,
                sapling: true,
                transparent: false,
            },
            index: 0,
            address: "u1".to_string() + &"q".repeat(140),
            other_form: None,
            received: 150_000_000,
        },
        AddressRow {
            kind: AddressKind::Transparent {
                scope: "External".into(),
            },
            index: 0,
            address: "t1".to_string() + &"r".repeat(33),
            other_form: None,
            received: 0,
        },
    ];
    s
}

#[test]
fn too_small_terminal_says_so() {
    let out = render(&populated(), 60, 20);
    assert!(out.contains("terminal too small"));
}

#[test]
fn every_main_screen_renders() {
    let mut s = populated();
    for screen in [
        Screen::Home,
        Screen::Transactions,
        Screen::Receive,
        Screen::Addresses,
        Screen::Sync,
    ] {
        s.screen = screen;
        let out = render(&s, 100, 40);
        let header = out.lines().next().unwrap();
        for tab in Screen::ALL {
            assert!(header.contains(tab.title()), "{screen:?}: {tab:?} tab");
        }
        assert!(header.contains("syncing 25%"), "{screen:?} sync state");
        for noise in ["height", "watchonly-tui.dat", "mainnet", "·"] {
            assert!(!header.contains(noise), "{screen:?} header shows {noise}");
        }
    }

    s.screen = Screen::Home;
    let out = render(&s, 100, 40);
    let t = crate::theme::Theme::new(s.theme, s.color_depth);
    for row in super::bignum::render("1.5006", &t.balance).unwrap() {
        assert!(
            out.contains(&row.to_string()),
            "the balance is drawn in large digits"
        );
    }
    assert!(out.contains("ZEC"));
    assert!(out.contains("0.00025 ZEC pending"));
    for pool in ["orchard 1.5", "ironwood 0.0003", "sapling 0.00025"] {
        assert!(
            out.contains(pool),
            "{pool} missing from where the money sits"
        );
    }
    assert!(!out.contains("transparent"), "empty pools are left out");
    assert!(out.contains("Recent transactions"));
    assert!(
        out.contains("thanks for the coffee"),
        "recent transactions on home"
    );
    for noise in ["birthday", "server", "zec.rocks"] {
        assert!(!out.contains(noise), "home shows {noise}");
    }

    s.screen = Screen::Transactions;
    let out = render(&s, 100, 40);
    assert!(out.contains("+1.5"));
    assert!(out.contains("thanks for the coffee"));
    assert!(out.contains("pending"));
    assert!(
        !out.contains("confirmed"),
        "settled transactions carry no label"
    );

    s.screen = Screen::Receive;
    let out = render(&s, 100, 40);
    assert!(out.contains("Unified address"));
    assert!(out.contains("orchard and sapling"));
    assert!(
        !out.contains("received"),
        "receive is for getting paid, not history"
    );

    s.screen = Screen::Addresses;
    let out = render(&s, 100, 40);
    assert!(out.contains("transparent"));
    assert!(
        !out.contains("external"),
        "only receiving addresses, so no scope"
    );

    s.screen = Screen::Sync;
    let out = render(&s, 100, 40);
    assert!(out.contains("Syncing"));
    assert!(out.contains("25%"));
    for noise in [
        "batches",
        "outputs",
        "next check",
        "session started",
        "latest block",
    ] {
        assert!(!out.contains(noise), "sync shows {noise}");
    }
}

/// The populated wallet with a scan plan: scanned at both ends, a live batch at the tip.
fn planned() -> State {
    let mut s = populated();
    s.screen = Screen::Sync;
    s.sync.birthday = Some(2_500_000);
    s.sync.chain_ranges = vec![
        ChainRange {
            start: 2_500_000,
            end: 2_530_000,
            priority: RangePriority::Scanned,
        },
        ChainRange {
            start: 2_530_000,
            end: 2_560_000,
            priority: RangePriority::Historic,
        },
        ChainRange {
            start: 2_560_000,
            end: 2_580_000,
            priority: RangePriority::Verify,
        },
        ChainRange {
            start: 2_580_000,
            end: 2_600_001,
            priority: RangePriority::ChainTip,
        },
    ];
    s.sync.start_batch(2_590_000, 2_600_001, 10, Instant::now());
    s
}

#[test]
fn sync_strip_spans_the_birthday_to_tip() {
    let s = planned();
    let out = render(&s, 100, 40);
    let strip = out.lines().find(|l| l.contains('━')).expect("a strip");
    assert!(
        strip.trim_start().starts_with('━'),
        "scanned from the birthday"
    );
    assert!(strip.contains('─'), "not yet scanned in the middle");
    assert!(out.contains("2,500,000"));
    assert!(out.contains("2,600,000"));
    for glyph in ['▒', '▓', '◆', '▰', '■'] {
        assert!(
            !out.contains(glyph),
            "the strip draws three stages only: {glyph}"
        );
    }
}

#[test]
fn sync_strip_shows_the_live_batch_in_the_accent() {
    let s = planned();
    let t = crate::theme::Theme::new(s.theme, s.color_depth);
    let buffer = draw(&s, 100, 40);
    let row = (0..buffer.area.height)
        .find(|y| (0..buffer.area.width).any(|x| buffer[(x, *y)].symbol() == "━"))
        .unwrap();
    // the batch covers the last tenth of the chain
    let last = (0..buffer.area.width)
        .rev()
        .find(|x| buffer[(*x, row)].symbol() != " ")
        .unwrap();
    assert_eq!(buffer[(last, row)].fg, t.accent.fg.unwrap());
}

#[test]
fn m_swaps_the_strip_for_the_chain_map() {
    let mut s = planned();
    s.txs[0].height = 2_510_000;
    s.sync_map = true;
    let out = render(&s, 100, 40);
    assert!(out.contains('■'), "scanned cells");
    assert!(out.contains('·'), "cells not yet scanned");
    assert!(out.contains('◆'), "the transaction at its height");
    assert!(out.contains("transaction"), "a legend");
    assert!(!out.contains('━'), "no strip beside the map");
    let footer = out.lines().nth(39).unwrap();
    assert!(footer.contains("m strip"), "{footer}");
}

#[test]
fn the_chain_map_fits_the_smallest_terminal() {
    let mut s = planned();
    s.sync_map = true;
    s.sync.error = Some("connection refused".into());
    s.sync.last_found = Some(crate::app::FoundTx {
        txid: "cd".repeat(32),
        confirmed: true,
        at: s.now,
    });
    let out = render(&s, super::MIN_WIDTH, super::MIN_HEIGHT);
    assert!(out.contains('■'), "{out}");
    assert!(out.contains("transaction"), "the legend fits: {out}");
    assert!(out.contains("Last found"), "{out}");
}

#[test]
fn sync_states_say_what_to_expect() {
    let mut s = planned();
    s.sync.mode = SyncMode::Paused;
    assert!(render(&s, 100, 40).contains("Nothing is scanned until you resume."));

    s.sync.mode = SyncMode::NotRunning;
    s.sync.sessions_done = 1;
    s.sync.clear_live_batches();
    let out = render(&s, 100, 40);
    assert!(out.contains("Up to date"));
    assert!(out.contains("block 2,600,000"));
    assert!(out.contains("Watching for new blocks."));

    s.sync.error = Some("connection refused".into());
    s.sync.next_launch = Some(s.now + std::time::Duration::from_secs(30));
    let out = render(&s, 100, 40);
    assert!(out.contains("Sync failed"));
    assert!(out.contains("connection refused"));
    assert!(out.contains("trying again in 30s"));
}

/// Whether the Sync screen looks different one tick later.
fn moves(state: &State) -> bool {
    let mut later = state.clone();
    crate::app::reduce(
        &mut later,
        crate::app::Action::Tick(state.now + std::time::Duration::from_millis(250)),
    );
    render(state, 100, 40) != render(&later, 100, 40)
}

#[test]
fn the_live_batch_moves_on_every_tick() {
    let mut s = planned();
    assert!(moves(&s), "the strip");
    s.sync_map = true;
    assert!(moves(&s), "the map");
}

#[test]
fn a_running_sync_moves_even_between_batches() {
    let mut s = planned();
    s.sync.clear_live_batches();
    assert!(moves(&s), "no batch is live, but the sync still runs");
    s.sync.clear_scan_plan();
    assert!(moves(&s), "no plan yet");
}

#[test]
fn nothing_moves_unless_the_sync_runs() {
    let mut s = planned();
    for mode in [SyncMode::Paused, SyncMode::Stopping, SyncMode::NotRunning] {
        s.sync.mode = mode;
        assert!(!moves(&s), "{mode:?}");
    }
}

#[test]
fn the_last_find_sits_on_the_bottom_row() {
    let mut s = planned();
    s.sync.last_found = Some(crate::app::FoundTx {
        txid: "cd".repeat(32),
        confirmed: false,
        at: s.now,
    });
    let out = render(&s, 100, 40);
    let lines: Vec<&str> = out.lines().collect();
    // the body ends above the separator and the footer
    assert!(lines[37].contains("Last found"), "{}", lines[37]);
    assert!(lines[37].contains("pending"));
}

#[test]
fn the_network_appears_only_when_it_is_not_mainnet() {
    let mut s = populated();
    assert!(
        !render(&s, 100, 40)
            .lines()
            .next()
            .unwrap()
            .contains("mainnet")
    );
    s.wallet.as_mut().unwrap().network = Network::Testnet;
    assert!(
        render(&s, 100, 40)
            .lines()
            .next()
            .unwrap()
            .contains("testnet")
    );
}

#[test]
fn the_active_tab_is_highlighted() {
    let mut s = populated();
    s.theme = index_of("gruvbox-dark").unwrap();
    let surface = Color::Rgb(0x50, 0x49, 0x45);
    for screen in Screen::ALL {
        s.screen = screen;
        let buffer = draw(&s, 100, 40);
        let header: String = (0..100)
            .map(|x| buffer[(x, 0)].symbol().to_string())
            .collect();
        let at = header.find(screen.title()).unwrap() as u16;
        assert_eq!(
            buffer[(at, 0)].bg,
            surface,
            "{screen:?} tab is not highlighted"
        );
        for other in Screen::ALL.into_iter().filter(|o| *o != screen) {
            let at = header.find(other.title()).unwrap() as u16;
            assert_ne!(buffer[(at, 0)].bg, surface, "{other:?} highlighted too");
        }
    }
}

#[test]
fn no_screen_shows_a_confirmation_count() {
    let mut s = populated();
    for screen in [
        Screen::Home,
        Screen::Transactions,
        Screen::Receive,
        Screen::Addresses,
        Screen::Sync,
    ] {
        s.screen = screen;
        assert!(
            !render(&s, 100, 40).contains("confirmations"),
            "{screen:?} still counts confirmations"
        );
    }
    s.screen = Screen::Transactions;
    s.overlay = Overlay::TxDetail {
        mode: DetailMode::InputsOutputs,
    };
    let out = render(&s, 100, 40);
    assert!(!out.contains("confirmations"));
    assert!(
        out.contains("confirmed in block 2,599,990"),
        "the height stays"
    );
}

#[test]
fn overlays_render() {
    let mut s = populated();
    for overlay in [
        Overlay::Help,
        Overlay::TxDetail {
            mode: DetailMode::InputsOutputs,
        },
        Overlay::TxDetail {
            mode: DetailMode::WalletEvents,
        },
        Overlay::RescanConfirm,
        Overlay::AddressQr,
        Overlay::PqKeyImport {
            input: "uvi1abc".into(),
            error: Some("bad key".into()),
        },
        Overlay::ThemePicker { original: 0 },
    ] {
        s.overlay = overlay.clone();
        let out = render(&s, 100, 40);
        match overlay {
            Overlay::Help => assert!(out.contains("Everywhere")),
            Overlay::TxDetail {
                mode: DetailMode::InputsOutputs,
            } => {
                assert!(out.contains("Inputs and outputs"));
                assert!(
                    out.contains("second line"),
                    "the whole memo, not just its first line"
                );
                assert!(out.contains("index 0"), "output position");
                assert!(out.contains("external"), "output scope");
                assert!(out.contains("unspent"), "spend state");
            }
            Overlay::TxDetail { .. } => assert!(out.contains("Wallet events")),
            Overlay::RescanConfirm => assert!(out.contains("block 2,500,000")),
            Overlay::AddressQr => assert!(out.contains("Unified address")),
            Overlay::PqKeyImport { .. } => {
                assert!(out.contains("> uvi1abc"));
                assert!(out.contains("bad key"));
            }
            Overlay::ThemePicker { .. } => {
                for def in THEMES {
                    assert!(
                        out.contains(def.name),
                        "{} missing from the picker",
                        def.name
                    );
                }
                assert!(out.contains("current"), "the theme Esc restores is marked");
            }
            Overlay::None => unreachable!(),
        }
    }
    // the outgoing address wraps in the detail view instead of being cut
    s.overlay = Overlay::TxDetail {
        mode: DetailMode::InputsOutputs,
    };
    s.tx_selected = 1;
    let out = render(&s, 100, 40);
    assert!(out.contains("xxxxxxxx"));
    assert!(out.contains("fee"));
    // spent wallet outputs are listed, including the shielded pool they came from
    assert!(out.contains("Spent from this wallet"));
    assert!(out.contains("ironwood"), "the input's pool");
    assert!(out.contains("spent note memo"), "the input's memo");
    assert!(
        out.contains(":3"),
        "the input's index within its source transaction"
    );
    assert!(
        !out.contains("Received by this wallet"),
        "a section with nothing in it is not shown"
    );
}

#[test]
fn qr_fits_on_a_tall_terminal_and_explains_when_it_does_not() {
    let mut s = populated();
    s.screen = Screen::Receive;
    let tall = render(&s, 100, 60);
    assert!(tall.contains('█') || tall.contains('▀') || tall.contains('▄'));
    let short = render(&s, 100, 24);
    assert!(short.contains("Make the terminal larger to show the QR code."));
    s.ascii_qr = true;
    let ascii = render(&s, 160, 70);
    assert!(
        ascii.contains("##"),
        "ascii modules are two columns wide, so it needs a wide terminal"
    );
    assert!(render(&s, 100, 60).contains("Make the terminal larger"));
}

#[test]
fn startup_phases_render() {
    let now = Instant::now();
    let mut w = Wizard::new(None);
    w.network = Some(Network::Testnet);
    for step in [
        WizardStep::Ufvk,
        WizardStep::Server,
        WizardStep::Birthday,
        WizardStep::Passphrase,
        WizardStep::Confirm,
    ] {
        w.step = step;
        w.ufvk = "uviewtest1".to_string() + &"k".repeat(300);
        w.error = Some("something to show".into());
        let s = State::new(Phase::Wizard(w.clone()), now);
        let out = render(&s, 80, 24);
        assert!(out.contains("new watch-only wallet"), "{step:?}");
        assert!(out.contains("something to show"), "{step:?}");
    }
    let s = State::new(
        Phase::Passphrase(PassphrasePrompt {
            input: "abc".into(),
            error: None,
        }),
        now,
    );
    let out = render(&s, 80, 24);
    assert!(out.contains("•••"));
    assert!(!out.contains("abc"));
    let s = State::new(Phase::Loading("Opening wallet".into()), now);
    assert!(render(&s, 80, 24).contains("Opening wallet"));
    let s = State::new(Phase::Fatal("disk on fire".into()), now);
    assert!(render(&s, 80, 24).contains("disk on fire"));
    let mut s = populated();
    s.phase = Phase::ShuttingDown;
    assert!(render(&s, 80, 24).contains("Saving the wallet"));
}

#[test]
fn empty_wallet_has_friendly_messages() {
    let mut s = populated();
    s.txs.clear();
    s.addresses.clear();
    s.screen = Screen::Transactions;
    assert!(render(&s, 80, 24).contains("No transactions yet"));
    s.screen = Screen::Home;
    assert!(render(&s, 80, 24).contains("No transactions yet"));
    s.screen = Screen::Receive;
    assert!(render(&s, 80, 24).contains("Press n to make one"));
    s.screen = Screen::Addresses;
    assert!(render(&s, 80, 24).contains("No addresses yet."));
}

#[test]
fn both_detail_views_draw_a_flow_diagram() {
    let mut s = populated();
    let tx = &mut s.txs[1];
    let input = |pool, value, source: &str, output_index| InputRow {
        pool,
        value,
        source_txid: source.repeat(32),
        output_index,
        memo: None,
        pending: false,
    };
    tx.inputs = vec![
        input(Pool::Ironwood, 20_000, "ab", 3),
        input(Pool::Orchard, 50_000, "cd", 0),
        input(Pool::Transparent, 100_000, "ef", 1),
    ];
    let output = |pool, role, value, index, scope: &str| OutputRow {
        pool,
        role,
        value,
        index,
        address: None,
        memo: None,
        spend: SpendState::Unspent,
        scope: Some(scope.to_string()),
    };
    tx.outputs = vec![
        output(Pool::Sapling, OutputRole::Sent, 10_000, 0, "External"),
        output(Pool::Orchard, OutputRole::Change, 150_000, 1, "Internal"),
    ];
    let event = |kind: &str, value| WalletEventRow {
        kind: kind.to_string(),
        value,
        recipient: None,
        pool_received: None,
        memos: Vec::new(),
    };
    tx.wallet_events = vec![
        event("received", 150_000),
        event("sent", 10_000),
        event("shield", 100_000),
    ];
    s.screen = Screen::Transactions;
    s.tx_selected = 1;

    s.overlay = Overlay::TxDetail {
        mode: DetailMode::InputsOutputs,
    };
    let out = render(&s, 100, 30);
    assert!(out.contains("─┼──┤"), "three inputs funnel into the box");
    assert!(out.contains("├──┬─"), "the box forks into two outputs");
    assert!(out.contains("fee 0.0001"), "the box carries the fee");
    assert!(out.contains("change"), "the change output is labelled");
    assert!(out.contains("ironwood"), "every pool reaches the diagram");

    s.overlay = Overlay::TxDetail {
        mode: DetailMode::WalletEvents,
    };
    let out = render(&s, 100, 30);
    assert!(out.contains("────┤"), "a lone received event needs no bus");
    assert!(out.contains("shield"), "outgoing events leave on the right");

    // the smallest supported terminal still gets a diagram
    s.overlay = Overlay::TxDetail {
        mode: DetailMode::InputsOutputs,
    };
    assert!(render(&s, 80, 24).contains("──┤"));
}

/// Every colour a rendered screen uses, foreground and background.
fn colours(buffer: &Buffer) -> Vec<Color> {
    buffer
        .content()
        .iter()
        .flat_map(|cell| [cell.fg, cell.bg])
        .collect()
}

fn every_view(s: &mut State) -> Vec<String> {
    let mut seen = Vec::new();
    for screen in [
        Screen::Home,
        Screen::Transactions,
        Screen::Receive,
        Screen::Addresses,
        Screen::Sync,
    ] {
        s.screen = screen;
        for overlay in [
            Overlay::None,
            Overlay::Help,
            Overlay::TxDetail {
                mode: DetailMode::InputsOutputs,
            },
            Overlay::TxDetail {
                mode: DetailMode::WalletEvents,
            },
            Overlay::RescanConfirm,
            Overlay::AddressQr,
            Overlay::ThemePicker { original: 0 },
        ] {
            s.overlay = overlay;
            seen.push(render(s, 80, 24));
            seen.push(render(s, 120, 50));
        }
    }
    s.overlay = Overlay::None;
    seen
}

#[test]
fn every_theme_draws_every_view_at_both_depths() {
    for depth in [ColorDepth::TrueColor, ColorDepth::Ansi256] {
        for i in 0..THEMES.len() {
            let mut s = populated();
            s.theme = i;
            s.color_depth = depth;
            assert!(!every_view(&mut s).is_empty());
            let mut w = State::new(Phase::Wizard(Wizard::new(None)), Instant::now());
            w.theme = i;
            w.color_depth = depth;
            assert!(render(&w, 80, 24).contains("new watch-only wallet"));
        }
    }
}

#[test]
fn a_palette_theme_paints_its_background_and_accent() {
    let mut s = populated();
    s.theme = index_of("gruvbox-dark").unwrap();
    let buffer = draw(&s, 100, 40);
    let gruvbox_bg = Color::Rgb(0x28, 0x28, 0x28);
    assert!(
        buffer.content().iter().all(|cell| cell.bg != Color::Reset),
        "no cell is left on the terminal's own background"
    );
    assert_eq!(
        buffer[(99, 39)].bg,
        gruvbox_bg,
        "even an empty corner is themed"
    );
    let header: String = (0..100)
        .map(|x| buffer[(x, 0)].symbol().to_string())
        .collect();
    let key = header.find("Transactions").unwrap() as u16;
    assert_eq!(
        buffer[(key, 0)].fg,
        Color::Rgb(0xfe, 0x80, 0x19),
        "an inactive tab shows its key letter in the accent"
    );

    s.theme = index_of("catppuccin-latte").unwrap();
    assert_eq!(draw(&s, 100, 40)[(99, 39)].bg, Color::Rgb(0xef, 0xf1, 0xf5));
}

#[test]
fn a_256_colour_terminal_never_receives_24_bit_colour() {
    let mut s = populated();
    s.color_depth = ColorDepth::Ansi256;
    for (i, def) in THEMES.iter().enumerate() {
        s.theme = i;
        for screen in [Screen::Home, Screen::Transactions, Screen::Receive] {
            s.screen = screen;
            assert!(
                !colours(&draw(&s, 100, 60))
                    .iter()
                    .any(|c| matches!(c, Color::Rgb(..))),
                "{} leaked 24-bit colour on {screen:?}",
                def.id
            );
        }
    }
}

#[test]
fn monochrome_uses_no_colour_at_all() {
    let mut s = populated();
    s.theme = index_of("mono").unwrap();
    for out in every_view(&mut s) {
        assert!(!out.is_empty());
    }
    for screen in [Screen::Home, Screen::Transactions, Screen::Receive] {
        s.screen = screen;
        assert!(
            colours(&draw(&s, 100, 60))
                .iter()
                .all(|c| *c == Color::Reset),
            "{screen:?} coloured something under NO_COLOR"
        );
    }
}

#[test]
fn qr_codes_are_drawn_in_the_themes_high_contrast_tones() {
    let mut s = populated();
    s.screen = Screen::Receive;
    for id in ["catppuccin-latte", "gruvbox-dark", "nord"] {
        s.theme = index_of(id).unwrap();
        let qr = crate::theme::Theme::new(s.theme, s.color_depth).qr.unwrap();
        let buffer = draw(&s, 100, 60);
        let module = buffer
            .content()
            .iter()
            .find(|cell| matches!(cell.symbol(), "█" | "▀" | "▄"))
            .expect("a QR code is drawn");
        assert_eq!((Some(module.fg), Some(module.bg)), (qr.fg, qr.bg), "{id}");
        assert_ne!(
            module.bg,
            Color::Rgb(255, 255, 255),
            "{id} paper is tinted, not white"
        );
    }
}

#[test]
fn pools_are_told_apart_by_colour() {
    let mut s = populated();
    s.theme = index_of("nord").unwrap();
    s.balance.transparent.confirmed = 70_000;
    s.balance.pq_transparent.confirmed = 60_000;
    let buffer = draw(&s, 100, 40);
    let fg_of = |word: &str| {
        let text = render(&s, 100, 40);
        let row = text
            .lines()
            .position(|l| l.contains("orchard") && l.contains("transparent"))
            .unwrap();
        let col = text.lines().nth(row).unwrap().find(word).unwrap();
        buffer[(col as u16, row as u16)].fg
    };
    let pools = [
        "orchard",
        "ironwood",
        "sapling",
        "transparent",
        "pq transparent",
    ]
    .map(fg_of);
    for (i, a) in pools.iter().enumerate() {
        for b in &pools[i + 1..] {
            assert_ne!(a, b, "two pools share a colour");
        }
    }
}

#[test]
fn other_form_of_an_address_is_labelled() {
    let mut s = populated();
    s.addresses[0].address = "zu1".to_string() + &"q".repeat(90);
    s.addresses[0].other_form = Some("u1".to_string() + &"w".repeat(90));
    s.screen = Screen::Receive;
    let out = render(&s, 100, 40);
    assert!(out.contains("zu1qqq"));
    assert!(!out.contains("Other form"));

    s.show_other_form = true;
    let out = render(&s, 100, 40);
    assert!(out.contains("u1www"));
    assert!(!out.contains("zu1q"));
    assert!(out.contains("Other form"));
    s.screen = Screen::Addresses;
    assert!(render(&s, 100, 40).contains("u1www"));
}

#[test]
fn post_quantum_address_shows_its_warnings() {
    let mut s = populated();
    s.screen = Screen::Receive;
    s.receive_kind = ReceiveKind::PqTransparent;
    assert!(render(&s, 100, 40).contains("No post-quantum transparent address."));

    let row = |used, scanned| AddressRow {
        kind: AddressKind::PqTransparent { used, scanned },
        index: 0,
        address: "tu1".to_string() + &"q".repeat(90),
        other_form: None,
        received: 0,
    };
    s.addresses.push(row(false, true));
    let out = render(&s, 100, 40);
    assert!(out.contains("Show the post-quantum transparent address?"));
    assert!(!out.contains("tu1q"));
    s.screen = Screen::Addresses;
    assert!(!render(&s, 100, 40).contains("tu1q"));

    s.screen = Screen::Receive;
    s.pq_linking_agreed = true;
    let out = render(&s, 100, 40);
    assert!(out.contains("Post-quantum transparent address"));
    assert!(out.contains("tu1qqq"));
    assert!(!out.contains("Already paid"));
    assert!(!out.contains("Not scanned yet"));

    *s.addresses.last_mut().unwrap() = row(true, false);
    let out = render(&s, 100, 40);
    assert!(out.contains("Already paid"));
    assert!(out.contains("Not scanned yet"));

    s.screen = Screen::Addresses;
    assert!(render(&s, 100, 40).contains("post-quantum transparent"));
}

#[test]
fn change_is_listed_last_and_left_uncoloured() {
    let mut s = populated();
    s.theme = index_of("gruvbox-dark").unwrap();
    let muted = Color::Rgb(0xa8, 0x99, 0x84);
    let tx = &mut s.txs[1];
    let output = |pool, role, value, index, scope: &str| OutputRow {
        pool,
        role,
        value,
        index,
        address: None,
        memo: None,
        spend: SpendState::Unspent,
        scope: Some(scope.to_string()),
    };
    // change first in the data, to prove the view reorders it
    tx.outputs = vec![
        output(Pool::Orchard, OutputRole::Change, 150_000, 1, "Internal"),
        output(Pool::Sapling, OutputRole::Sent, 10_000, 0, "External"),
    ];
    s.screen = Screen::Transactions;
    s.tx_selected = 1;
    s.overlay = Overlay::TxDetail {
        mode: DetailMode::InputsOutputs,
    };
    let buffer = draw(&s, 100, 40);
    let text = render(&s, 100, 40);
    let lines: Vec<&str> = text.lines().collect();
    // the colour of the first cell of `word` on `row`
    let fg_at = |row: usize, word: &str| {
        let byte = lines[row].find(word).unwrap();
        let col = lines[row][..byte].chars().count() as u16;
        buffer[(col, row as u16)].fg
    };

    // in the diagram, the payment comes first in its pool colour; change follows, muted
    let paid = lines
        .iter()
        .position(|l| l.contains("sapling") && l.contains("sent"))
        .unwrap();
    let back = lines
        .iter()
        .position(|l| l.contains("orchard") && l.contains("change"))
        .unwrap();
    assert!(paid < back, "change is drawn after the payment");
    assert_eq!(
        fg_at(paid, "0.0001"),
        Color::Rgb(0xd6, 0x5d, 0x0e),
        "payment in sapling colour"
    );
    assert_eq!(fg_at(back, "0.0015"), muted, "change is not coloured");

    // in the lists, change has its own section after the payments, not under received
    assert!(
        !lines.iter().any(|l| l.contains("Received by this wallet")),
        "change is not a receipt"
    );
    let sent = lines
        .iter()
        .position(|l| l.contains("Sent to others"))
        .unwrap();
    let change = lines.iter().position(|l| l.trim() == "Change").unwrap();
    assert!(sent < change, "change comes last");
    assert_eq!(
        fg_at(change + 1, "orchard"),
        muted,
        "the change line is muted"
    );

    // a transaction without change has no change section
    s.txs[1].outputs.retain(|o| o.role == OutputRole::Sent);
    assert!(!render(&s, 100, 40).lines().any(|l| l.trim() == "Change"));
}

/// Column where the first line containing `needle` starts, counted in cells.
fn indent_of(out: &str, needle: &str) -> usize {
    let line = out.lines().find(|l| l.contains(needle)).expect(needle);
    line.chars().take_while(|c| *c == ' ').count()
}

/// Every piece of content starts at the same left edge.
const EDGE: usize = super::EDGE as usize;

#[test]
fn empty_states_start_at_the_content_edge_not_the_centre() {
    let mut s = populated();
    s.txs.clear();
    s.addresses.clear();
    for (screen, message) in [
        (Screen::Home, "No transactions yet"),
        (Screen::Transactions, "No transactions yet"),
        (Screen::Receive, "No unified address yet"),
        (Screen::Addresses, "No addresses yet"),
    ] {
        s.screen = screen;
        assert_eq!(indent_of(&render(&s, 120, 30), message), EDGE, "{screen:?}");
    }
}

#[test]
fn the_transaction_diagram_starts_at_the_content_edge() {
    let mut s = populated();
    s.screen = Screen::Transactions;
    s.tx_selected = 1;
    for width in [80, 120, 200] {
        for mode in [DetailMode::InputsOutputs, DetailMode::WalletEvents] {
            s.overlay = Overlay::TxDetail { mode };
            let out = render(&s, width, 40);
            let diagram = out
                .lines()
                .filter(|l| l.contains(['┌', '│', '┤', '├', '└']));
            let edge = diagram
                .map(|l| l.chars().take_while(|c| *c == ' ').count())
                .min()
                .expect("a diagram is drawn");
            assert_eq!(edge, EDGE, "{mode:?} at {width} columns");
            assert_eq!(
                indent_of(&out, "amount"),
                EDGE,
                "the summary shares the edge"
            );
        }
    }
}

#[test]
fn the_qr_code_stays_beside_its_address_on_a_wide_terminal() {
    let mut s = populated();
    s.screen = Screen::Receive;
    let out = render(&s, 220, 50);
    let qr_column = out
        .lines()
        .filter_map(|l| l.chars().position(|c| matches!(c, '█' | '▀' | '▄')))
        .min()
        .expect("a QR code is drawn");
    assert!(qr_column < 70, "the QR code drifted to column {qr_column}");
    assert_eq!(indent_of(&out, "Unified address"), EDGE);
}

#[test]
fn the_bars_share_the_bodys_edges() {
    let mut s = populated();
    s.theme = index_of("gruvbox-dark").unwrap();
    let surface = Color::Rgb(0x50, 0x49, 0x45);
    let (w, h) = (100u16, 30u16);
    let buffer = draw(&s, w, h);
    let out = render(&s, w, h);
    let lines: Vec<&str> = out.lines().collect();
    // the active tab's pill starts on the edge, like the body's text
    assert_eq!(
        buffer[(EDGE as u16 - 1, 0)].bg,
        Color::Rgb(0x28, 0x28, 0x28)
    );
    assert_eq!(
        buffer[(EDGE as u16, 0)].bg,
        surface,
        "the Home pill starts at the edge"
    );
    // the status ends two columns from the right, mirroring the left
    let header = lines[0].trim_end();
    assert_eq!(
        header.chars().count(),
        usize::from(w) - EDGE,
        "status ends at the edge"
    );
    // the footer's first key and the body's first word share a column
    let footer = lines[usize::from(h) - 1];
    assert_eq!(footer.chars().take_while(|c| *c == ' ').count(), EDGE);
    assert_eq!(indent_of(&out, "Recent transactions"), EDGE);
}

/// The reported mainnet transaction: 0.0102 ZEC of Orchard moved into the wallet's own Ironwood
/// address, with a zero-value Orchard padding output. ekdromos reports it as a pool move worth
/// 0.01, with one wallet event carrying that amount.
fn pool_move() -> State {
    let mut s = populated();
    let tx = &mut s.txs[1];
    tx.kind = TxKind::Moved(Pool::Ironwood);
    tx.value = 1_000_000;
    tx.fee = Some(20_000);
    tx.inputs = vec![InputRow {
        pool: Pool::Orchard,
        value: 1_020_000,
        source_txid: "ab".repeat(32),
        output_index: 0,
        memo: None,
        pending: false,
    }];
    let output = |pool, role, value| OutputRow {
        pool,
        role,
        value,
        index: 1,
        address: None,
        memo: None,
        spend: SpendState::Unspent,
        scope: Some("Internal".into()),
    };
    tx.outputs = vec![
        output(Pool::Ironwood, OutputRole::ToSelf, 1_000_000),
        output(Pool::Orchard, OutputRole::Change, 0),
    ];
    tx.wallet_events = vec![WalletEventRow {
        kind: "moved to ironwood".into(),
        value: 1_000_000,
        recipient: None,
        pool_received: Some("Ironwood".into()),
        memos: Vec::new(),
    }];
    s.screen = Screen::Transactions;
    s.tx_selected = 1;
    s
}

#[test]
fn a_move_between_pools_names_the_pool_and_never_says_sent() {
    let mut s = pool_move();
    s.overlay = Overlay::TxDetail {
        mode: DetailMode::InputsOutputs,
    };
    let out = render(&s, 100, 40);
    let diagram: Vec<&str> = out
        .lines()
        .filter(|l| l.contains(['┌', '│', '┤', '├', '└']))
        .collect();
    assert!(
        diagram.iter().any(|l| l.contains("moved to ironwood")),
        "the box names the pool"
    );
    assert!(
        diagram
            .iter()
            .any(|l| l.contains("0.01") && l.contains("self"))
    );
    assert!(
        diagram
            .iter()
            .any(|l| l.contains("orchard") && l.contains("change")),
        "the zero padding is change"
    );
    assert!(
        !diagram.iter().any(|l| l.contains("sent")),
        "nothing that stays in the wallet is called sent"
    );
    assert_eq!(
        diagram.iter().filter(|l| l.contains("0.01")).count(),
        1,
        "the Ironwood output appears once"
    );
    assert!(out.contains("Sent to this wallet"));
    assert!(!out.contains("Sent to others"));

    // the list names it too, with the moved amount and no sign
    s.overlay = Overlay::None;
    let list = render(&s, 100, 40);
    let row = list
        .lines()
        .find(|l| l.contains("moved to ironwood"))
        .unwrap();
    assert!(row.contains("0.01") && !row.contains("-0.01") && !row.contains("+0.01"));
}

#[test]
fn wallet_events_show_their_amounts() {
    let mut s = pool_move();
    s.overlay = Overlay::TxDetail {
        mode: DetailMode::WalletEvents,
    };
    let out = render(&s, 100, 40);
    assert!(out.contains("moved to ironwood"));
    assert!(out.contains("0.01000000 ZEC"), "the moved amount, not zero");
    assert!(!out.contains("memo to self"));
}

#[test]
fn a_same_pool_send_to_self_keeps_its_name() {
    let mut s = pool_move();
    s.txs[1].kind = TxKind::SentToSelf;
    s.overlay = Overlay::None;
    assert!(render(&s, 100, 40).contains("sent to self"));
}

#[test]
fn the_kind_and_the_memo_each_have_their_own_column() {
    let mut s = populated();
    for screen in [Screen::Home, Screen::Transactions] {
        s.screen = screen;
        let out = render(&s, 100, 40);
        let rows: Vec<&str> = out.lines().filter(|l| l.contains("2023-11-1")).collect();
        let received = rows
            .iter()
            .find(|l| l.contains("thanks"))
            .expect("the row with a memo");
        let sent = rows
            .iter()
            .find(|l| l.contains("pending"))
            .expect("the row without one");
        // the row with a memo still says what kind of transaction it was
        assert!(received.contains("received"), "{screen:?}: {received}");
        let col = |row: &str, word: &str| row[..row.find(word).unwrap()].chars().count();
        assert_eq!(
            col(received, "received"),
            col(sent, "sent"),
            "{screen:?}: kinds share a column"
        );
        assert!(
            col(received, "thanks") > col(received, "received") + "received".len(),
            "{screen:?}: the memo sits in its own column after the kind"
        );
    }
}
