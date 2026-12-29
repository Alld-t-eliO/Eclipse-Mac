//! Interactive home. Keep the line interface for pipes and basic terminals.
mod categories;
mod design;
#[cfg(test)]
mod preview;
pub(crate) mod shell;
use crate::{
    dashboard, notices,
    queue::Direct as Job,
    state,
    support::*,
    term::{self, safe, Menu},
};
use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    execute, terminal,
};
use design::draw;
pub(crate) use design::Ink;
pub(crate) use design::Palette;
use ratatui::{
    prelude::*,
    widgets::{Block, Gauge, List, ListItem, ListState, Paragraph, Wrap},
};
use std::{
    io::{self, IsTerminal},
    time::Duration,
};

pub fn supported() -> bool {
    io::stdin().is_terminal()
        && io::stdout().is_terminal()
        && std::env::var_os("ECLIPSE_LINE_INPUT").is_none()
        && std::env::var("TERM").as_deref() != Ok("dumb")
}
pub(crate) struct Reset(Option<shell::Session>);
pub(crate) fn terminal_ui() -> R<(Reset, Terminal<CrosstermBackend<io::Stdout>>)> {
    require(supported(), "Terminal interactif requis")?;
    let reset = Reset(shell::enter()?);
    terminal::enable_raw_mode()?;
    // A fresh fullscreen buffer has no cursor to preserve. Avoid a terminal
    // position query, which can consume input or stall on a PTY.
    execute!(
        io::stdout(),
        terminal::Clear(terminal::ClearType::All),
        crossterm::cursor::MoveTo(0, 0)
    )?;
    Ok((reset, Terminal::new(CrosstermBackend::new(io::stdout()))?))
}
pub fn key(timeout: Duration) -> R<Option<KeyCode>> {
    if !event::poll(timeout)? {
        return Ok(None);
    }
    match event::read()? {
        Event::Key(k) if k.kind != KeyEventKind::Release => Ok(Some(match k.code {
            KeyCode::Char('c' | 'd') if k.modifiers.contains(KeyModifiers::CONTROL) => KeyCode::Esc,
            c => c,
        })),
        _ => Ok(None),
    }
}
impl Drop for Reset {
    fn drop(&mut self) {
        let _ = execute!(io::stdout(), crossterm::cursor::Show);
        drop(self.0.take());
        let _ = terminal::disable_raw_mode();
    }
}
const TITLES: [&str; 5] = [
    "À surveiller",
    "Infrastructure",
    "Notifications",
    "Changements",
    "Activité non vérifiée",
];
pub(crate) const DEFAULT_ORDER: &str = "12345";
pub(crate) fn order(s: &str) -> R<Vec<usize>> {
    let mut ids = Vec::new();
    for b in s.bytes() {
        require(matches!(b, b'1'..=b'5'), "Choisir des chiffres de 1 à 5")?;
        let i = (b - b'1') as usize;
        require(!ids.contains(&i), "Panneau en double")?;
        ids.push(i);
    }
    require(!ids.is_empty(), "Un panneau au minimum")?;
    Ok(ids)
}
pub fn configure() -> R {
    term::header("PANNEAUX DE L’ACCUEIL");
    for (i, title) in TITLES.iter().enumerate() {
        ui_line!("{} · {title}", i + 1);
    }
    ui_line!("Exemple 312 pour Notifications, À surveiller et Infrastructure. Les autres seront masqués.");
    let input = crate::ask("Ordre souhaité · 0 réinitialiser · Entrée annuler")?;
    if input.is_empty() {
        return Ok(());
    }
    let s = if input == "0" { DEFAULT_ORDER } else { &input };
    order(s)?;
    crate::preferences::change(|settings| settings.panels = s.to_owned())
}
pub fn layout_menu() -> R {
    let key = term::select(&term::entries(&[
        ("1", "Automatique"),
        ("2", "Panneaux superposés"),
        ("3", "Priorité aux données"),
        ("0", "Retour"),
    ]))?;
    if matches!(key.as_str(), "1" | "2" | "3") {
        crate::preferences::change(|settings| settings.layout = key)?;
    }
    Ok(())
}
struct View {
    panels: Vec<usize>,
    content: [Option<String>; 5],
    mode: String,
    metrics: [(String, String); 3],
    stamp: String,
    ink: Ink,
}
impl View {
    fn activate(&mut self, tab: usize) {
        let id = self.panels[tab];
        if self.content[id].is_some() {
            return;
        }
        let result = match id {
            0 | 3 => {
                let (attention, changes) = state::overview();
                self.content[0] = Some(attention.join("\n"));
                self.content[3] = Some(changes.join("\n"));
                return;
            }
            1 => state::profiles().map(|rows| {
                rows.into_iter()
                    .map(|p| format!("{} · {}", p.name, p.state))
                    .collect::<Vec<_>>()
                    .join("\n")
            }),
            2 => notices::lines("all").map(|v| v.join("\n")),
            _ => Ok(state::activity().join("\n")),
        };
        self.content[id] = Some(result.unwrap_or_else(|e| safe(&e.to_string())));
    }
    fn read() -> Self {
        let settings = crate::preferences::current();
        let panels = order(&settings.panels).unwrap_or_else(|_| (0..TITLES.len()).collect());
        let mode = settings.layout;
        let data = state::json(&dashboard::history("mac")).unwrap_or_default();
        let rows = data.as_array().map(Vec::as_slice).unwrap_or_default();
        let rows = &rows[rows.len().saturating_sub(24)..];
        let metrics = ["cpu", "ram", "disk"].map(|key| {
            let value = rows
                .last()
                .and_then(|v| v[key].as_f64())
                .filter(|n| (0.0..=100.0).contains(n))
                .map(|n| format!("{n:.0}%"))
                .unwrap_or_else(|| "—".into());
            (value, dashboard::plot(rows, key))
        });
        let stamp = rows
            .last()
            .map(|last| safe(state::text(&last["at"])))
            .unwrap_or_default();
        Self {
            stamp,
            metrics,
            ink: Ink::new(),
            panels,
            content: Default::default(),
            mode,
        }
    }
}
struct Screen {
    category: Option<(String, String)>,
    selected: usize,
    tab: usize,
    scroll: u16,
    status: String,
    stage: Option<(u16, String)>,
}
#[derive(Default)]
pub struct Position {
    key: String,
    panel: usize,
}
fn command_labels(menu: &Menu) -> Vec<String> {
    menu.iter()
        .map(|(k, t)| format!("{k:>2}  {}", safe(t)))
        .collect()
}
pub fn choose(
    menu: &Menu,
    bindings: &crate::preferences::Bindings,
    pos: &mut Position,
) -> R<String> {
    let labels = design::labels(menu, bindings);
    let commands = command_labels(menu);
    let mut palette: Option<Palette> = None;
    let mut v = View::read();
    let mut screen = Screen {
        category: None,
        selected: menu
            .iter()
            .position(|(k, _)| *k == pos.key)
            .unwrap_or_default(),
        tab: pos.panel.min(v.panels.len() - 1),
        scroll: 0,
        status: "/ Recherche   k Réglages   r Actualiser".into(),
        stage: None,
    };
    categories::focus(&mut screen, menu, &v);
    let (_reset, mut ui) = terminal_ui()?;
    let mut worker: Option<Job> = None;
    loop {
        if worker.as_ref().is_some_and(Job::finished) {
            let result = worker.take().unwrap().finish();
            drop(ui);
            drop(_reset);
            match result {
                Ok(s) => page(&s)?,
                Err(e) => page(&e.to_string())?,
            }
            return Ok("r".into());
        }
        if screen.category.is_none() {
            v.activate(screen.tab);
        }
        screen.stage = worker.as_ref().map(Job::stage);
        ui.draw(|f| draw(f, &labels, &commands, &v, &mut screen, palette.as_ref()))?;
        while let Some(job) = &worker {
            if event::poll(Duration::from_millis(150))? {
                break;
            }
            if job.finished() || Some(job.stage()) != screen.stage {
                break;
            }
        }
        if worker.is_some() && !event::poll(Duration::ZERO)? {
            continue;
        }
        let Event::Key(key) = event::read()? else {
            continue;
        };
        if key.kind == KeyEventKind::Release {
            continue;
        }
        let toggle = key.code == KeyCode::F(1)
            || (key.code == KeyCode::Char('p') && key.modifiers.contains(KeyModifiers::CONTROL));
        if toggle && worker.is_none() {
            palette = if palette.is_none() {
                Some(Palette::default())
            } else {
                None
            };
            continue;
        }
        if let Some(p) = &mut palette {
            let ids = p.results(&commands);
            match key.code {
                KeyCode::Esc => palette = None,
                KeyCode::Enter if !ids.is_empty() => {
                    screen.selected = ids[p.index];
                    palette = None;
                }
                code => p.edit(code, ids.len()),
            }
            if key.code != KeyCode::Enter || ids.is_empty() {
                continue;
            }
        }
        let len = menu.len();
        let choice = match key.code {
            KeyCode::Up => {
                screen.selected = (screen.selected + len - 1) % len;
                categories::focus(&mut screen, menu, &v);
                continue;
            }
            KeyCode::Down => {
                screen.selected = (screen.selected + 1) % len;
                categories::focus(&mut screen, menu, &v);
                continue;
            }
            KeyCode::Tab | KeyCode::Right | KeyCode::Left | KeyCode::BackTab => {
                screen.category = None;
                let n = v.panels.len();
                screen.tab = (screen.tab
                    + if matches!(key.code, KeyCode::Left | KeyCode::BackTab) {
                        n - 1
                    } else {
                        1
                    })
                    % n;
                screen.scroll = 0;
                continue;
            }
            KeyCode::PageDown => {
                screen.scroll = screen.scroll.saturating_add(5);
                continue;
            }
            KeyCode::PageUp => {
                screen.scroll = screen.scroll.saturating_sub(5);
                continue;
            }
            KeyCode::Char('c' | 'd') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                "0".to_string()
            }
            KeyCode::Esc => "0".to_string(),
            KeyCode::Enter => menu[screen.selected].0.clone(),
            KeyCode::Char(c) => c.to_ascii_lowercase().to_string(),
            _ => continue,
        };
        if let Some(job) = &worker {
            if choice == "q" {
                drop(ui);
                drop(_reset);
                worker.take().unwrap().manage()?;
                return Ok("r".into());
            }
            if matches!(choice.as_str(), "x" | "0") {
                job.cancel();
            }
            continue;
        }
        let choice = bindings.get(&choice).cloned().unwrap_or(choice);
        if !menu.iter().any(|(k, _)| *k == choice) {
            continue;
        }
        pos.panel = screen.tab;
        pos.key = choice.clone();
        if let Some((_, label)) = menu.iter().find(|(k, _)| *k == choice) {
            shell::title(&label.to_uppercase());
        }
        match choice.as_str() {
            "1" | "3" | "v" => match Job::start(&choice) {
                Ok(job) => worker = Some(job),
                Err(e) => {
                    drop(ui);
                    drop(_reset);
                    page(&e.to_string())?;
                    return Ok("r".into());
                }
            },
            "r" => {
                v = View::read();
                if screen.category.is_some() {
                    categories::focus(&mut screen, menu, &v);
                }
                screen.tab = screen.tab.min(v.panels.len() - 1);
                screen.scroll = 0;
            }
            _ => return Ok(choice),
        }
    }
}

impl Palette {
    pub fn edit(&mut self, code: KeyCode, count: usize) {
        match code {
            KeyCode::Up => self.index = self.index.saturating_sub(1),
            KeyCode::Down => self.index = (self.index + 1).min(count.saturating_sub(1)),
            KeyCode::Char(c) if !c.is_control() && self.query.len() < 64 => {
                self.query.push(c);
                self.index = 0;
            }
            KeyCode::Backspace => {
                self.query.pop();
                self.index = 0;
            }
            _ => {}
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn palette_filter() {
        let mut p = Palette {
            query: "GENERALE sante".into(),
            index: 0,
        };
        let labels = vec!["7 Santé générale".into(), "8 Autre".into()];
        assert_eq!(p.results(&labels), [0]);
        p.edit(KeyCode::Char('z'), 1);
        assert!(p.results(&labels).is_empty());
        p.edit(KeyCode::Down, 0);
        assert_eq!(p.index, 0);
    }
    #[test]
    fn panel_order() {
        assert_eq!(order("315").unwrap(), [2, 0, 4]);
        for bad in ["", "33", "6", "0", "é"] {
            assert!(order(bad).is_err());
        }
    }
    #[test]
    fn dashboard_layouts() {
        let v = View {
            panels: vec![2],
            content: [None, None, Some("Exemple".into()), None, None],
            mode: String::new(),
            metrics: std::array::from_fn(|_| ("42%".into(), "▂▅▆▃".into())),
            stamp: "12:00".into(),
            ink: Ink::new(),
        };
        let mut s = Screen {
            category: None,
            selected: 0,
            tab: 0,
            scroll: 0,
            status: String::new(),
            stage: Some((25, "Copie".into())),
        };
        for (w, h) in [(100, 30), (52, 24), (12, 4)] {
            let mut ui = Terminal::new(ratatui::backend::TestBackend::new(w, h)).unwrap();
            s.scroll = u16::MAX;
            ui.draw(|f| {
                draw(
                    f,
                    &["Sauvegardes".into()],
                    &["Créer une copie".into()],
                    &v,
                    &mut s,
                    None,
                )
            })
            .unwrap();
            let text: String = ui
                .backend()
                .buffer()
                .content()
                .iter()
                .map(|cell| cell.symbol())
                .collect();
            if w >= 52 {
                for part in ["ACCUEIL", "Sauvegardes", "Exemple", "25%", "x annuler"] {
                    assert!(text.contains(part), "{text}");
                }
            }
            if w == 100 {
                assert!(text.contains("CPU 42%"));
            }
        }
    }
}
