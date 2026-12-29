//! The outer session owns the alternate screen. Individual views only borrow raw input.
use super::*;
use std::cell::RefCell;

#[derive(Default)]
struct Page {
    title: String,
    lines: Vec<String>,
    displayed: bool,
    password_current: bool,
}
thread_local! {
    static PAGE: RefCell<Option<Page>> = const { RefCell::new(None) };
}
pub fn active() -> bool {
    PAGE.with_borrow(Option::is_some)
}
pub struct Session;
pub fn enter() -> R<Option<Session>> {
    if !supported() || active() {
        return Ok(None);
    }
    execute!(io::stdout(), terminal::EnterAlternateScreen)?;
    PAGE.with_borrow_mut(|page| *page = Some(Page::default()));
    Ok(Some(Session))
}
impl Drop for Session {
    fn drop(&mut self) {
        PAGE.with_borrow_mut(|page| *page = None);
        let _ = execute!(
            io::stdout(),
            terminal::LeaveAlternateScreen,
            crossterm::cursor::Show
        );
    }
}
pub fn title(title: &str) {
    PAGE.with_borrow_mut(|page| {
        if let Some(p) = page {
            *p = Page {
                title: safe(title),
                password_current: state::password_current(),
                ..Page::default()
            };
        }
    })
}
pub fn line(args: std::fmt::Arguments<'_>) {
    if crate::desktop::active() {
        return crate::desktop::line(&args.to_string());
    }
    if !active() {
        println!("{args}");
        return;
    }
    let text = args.to_string();
    PAGE.with_borrow_mut(|page| {
        if let Some(p) = page {
            if p.displayed {
                p.lines.clear();
                p.displayed = false;
            }
            for row in text.split('\n') {
                if p.lines.len() >= 5000 {
                    break;
                }
                p.lines.push(safe(row));
            }
        }
    })
}

pub struct Window {
    ui: Terminal<CrosstermBackend<io::Stdout>>,
    _reset: Reset,
    ink: Ink,
    scroll: u16,
}
impl Window {
    pub fn new() -> R<Self> {
        let (reset, ui) = terminal_ui()?;
        Ok(Self {
            ui,
            _reset: reset,
            ink: Ink::new(),
            scroll: 0,
        })
    }
    pub fn scroll(&mut self, key: KeyCode) -> bool {
        match key {
            KeyCode::PageUp => self.scroll = self.scroll.saturating_sub(5),
            KeyCode::PageDown => self.scroll = self.scroll.saturating_add(5),
            _ => return false,
        }
        true
    }
    pub fn render(&mut self, labels: &[String], index: Option<usize>, prompt: &str) -> R {
        let ink = self.ink;
        PAGE.with_borrow_mut(|page| -> R {
            let p = page.as_mut().ok_or_else(|| err("Session inactive"))?;
            p.displayed = true;
            self.ui
                .draw(|f| p.draw(f, ink, labels, index, prompt, &mut self.scroll))?;

            Ok(())
        })
    }
}
pub fn input(prompt: &str) -> R<String> {
    let cancel = || Err(io::Error::new(io::ErrorKind::Interrupted, "Saisie annulée"));
    let mut window = Window::new()?;
    let mut value = String::new();
    loop {
        window.render(&[], None, &format!("{} › {value}▏", safe(prompt)))?;
        let Event::Key(k) = event::read()? else {
            continue;
        };
        if k.kind == KeyEventKind::Release || window.scroll(k.code) {
            continue;
        }
        match k.code {
            KeyCode::Esc => return cancel(),
            KeyCode::Char('c' | 'd') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                return cancel()
            }
            KeyCode::Enter => return Ok(value.trim().to_owned()),
            KeyCode::Backspace => {
                value.pop();
            }
            KeyCode::Char(c) if !c.is_control() => {
                if value.len() + c.len_utf8() > 4095 {
                    return Err(err("Saisie trop longue"));
                }
                value.push(c)
            }
            _ => {}
        }
    }
}
pub fn refresh() -> R {
    if active() {
        Window::new()?.render(&[], None, "Actualisation automatique · Entrée pour arrêter")?;
    }
    Ok(())
}

impl Page {
    fn draw(
        &self,
        f: &mut Frame,
        ink: Ink,
        labels: &[String],
        index: Option<usize>,
        prompt: &str,
        scroll: &mut u16,
    ) {
        let title = if self.title.is_empty() {
            "ÉCLIPSE"
        } else {
            &self.title
        };
        let hint = if labels.is_empty() {
            "↵ Valider   Échap Retour   Pg↑↓ Défiler"
        } else if f.area().width < 72 {
            "↑↓ Choix   ↵ Valider   Échap Retour   ^P Filtrer"
        } else {
            "↑↓ Choix   ↵ Valider   Échap Retour   Ctrl+P Filtrer   Pg↑↓ Défiler"
        };
        let body = ink.frame(f, title, hint);
        let [main, bar] = Layout::vertical([Constraint::Min(1), Constraint::Length(3)]).areas(body);
        let content = if labels.is_empty() {
            main
        } else {
            let [nav, content] = if self.lines.is_empty() {
                [main, Rect::default()]
            } else if main.width >= 72 {
                Layout::horizontal([Constraint::Percentage(37), Constraint::Fill(1)]).areas(main)
            } else {
                Layout::vertical([Constraint::Percentage(46), Constraint::Fill(1)]).areas(main)
            };
            let mut state = ListState::default().with_selected(index);
            let list = List::new(labels.iter().map(String::as_str))
                .block(ink.panel("ACTIONS"))
                .highlight_style(ink.selected())
                .highlight_symbol("▸ ");
            f.render_stateful_widget(list, nav, &mut state);
            content
        };
        let badge = if self.password_current {
            " ● Mot de passe à jour "
        } else {
            " ○ Mot de passe à revoir "
        };
        let block = ink
            .panel(if labels.is_empty() {
                "DÉTAILS"
            } else {
                "VUE D’ENSEMBLE"
            })
            .title_bottom(
                Line::from(badge)
                    .right_aligned()
                    .fg(if self.password_current {
                        ink.ok
                    } else {
                        ink.dim
                    }),
            );
        let inner = block.inner(content);
        let rows = if self.lines.is_empty() {
            vec![Line::from(prompt.split_once(" › ").map_or(prompt, |x| x.0)).fg(ink.dim)]
        } else {
            self.lines.iter().map(|s| Line::from(s.as_str())).collect()
        };
        let paragraph = Paragraph::new(rows).wrap(Wrap { trim: false });
        if *scroll > 0 {
            let last = paragraph
                .line_count(inner.width)
                .saturating_sub(inner.height as usize);
            *scroll = last.min(*scroll as usize) as u16;
        }
        f.render_widget(paragraph.block(block).scroll((*scroll, 0)), content);
        let input = Line::from(prompt);
        let skip = input
            .width()
            .saturating_sub(bar.width.saturating_sub(4) as usize) as u16;
        f.render_widget(
            Paragraph::new(input)
                .scroll((0, skip))
                .block(ink.panel("").border_style(Style::new().fg(ink.hot))),
            bar,
        );
    }
}

// Keep sensitive input out of Page and Ratatui's diff buffers.
pub fn password(prompt: &str) -> R<String> {
    if crate::desktop::active() {
        return crate::desktop::input("password", prompt, &[]);
    }
    if active() {
        Window::new()?.render(&[], None, "Saisie masquée")?;
        let (_, height) = terminal::size()?;
        execute!(
            io::stdout(),
            crossterm::cursor::MoveTo(3, height.saturating_sub(3)),
            terminal::Clear(terminal::ClearType::UntilNewLine)
        )?;
    }
    rpassword::prompt_password(prompt)
}

#[cfg(test)]
pub(super) fn demo(f: &mut Frame, ink: Ink, detail: &str) {
    let page = Page {
        title: "SANTÉ GÉNÉRALE".into(),
        lines: detail.lines().map(String::from).collect(),
        password_current: true,
        ..Page::default()
    };
    let labels: Vec<_> = crate::health::actions()
        .iter()
        .map(|(k, l)| format!("[{k}] {l}"))
        .collect();
    page.draw(f, ink, &labels, Some(0), &labels[0], &mut 0);
}
