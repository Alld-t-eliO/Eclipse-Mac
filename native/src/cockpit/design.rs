//! Shared chrome and adaptive layout for full-screen views.
use super::*;
use ratatui::widgets::{BorderType, Clear, Padding};

#[derive(Clone, Copy)]
pub(crate) struct Ink {
    pub bg: Color,
    pub card: Color,
    pub text: Color,
    pub dim: Color,
    pub edge: Color,
    pub accent: Color,
    pub hot: Color,
    pub ok: Color,
}
impl Ink {
    pub fn new() -> Self {
        let [accent, edge, hot] = term::colors().read().unwrap().clone().map(|s| {
            let rgb = s
                .split(';')
                .filter_map(|x| x.parse::<u8>().ok())
                .collect::<Vec<_>>();
            match rgb.as_slice() {
                [r, g, b] => Color::Rgb(*r, *g, *b),
                _ => Color::Reset,
            }
        });
        if std::env::var_os("NO_COLOR").is_some() {
            return Self {
                bg: Color::Reset,
                card: Color::Reset,
                text: Color::Reset,
                dim: Color::Reset,
                edge: Color::Reset,
                accent: Color::Reset,
                hot: Color::Reset,
                ok: Color::Reset,
            };
        }
        Self {
            bg: Color::Rgb(11, 16, 29),
            card: Color::Rgb(20, 29, 47),
            text: Color::Rgb(226, 234, 248),
            dim: Color::Rgb(159, 178, 204),
            ok: Color::Rgb(94, 231, 184),
            accent,
            edge,
            hot,
        }
    }
    pub fn selected(self) -> Style {
        if self.accent == Color::Reset {
            Style::new().bold().reversed()
        } else {
            Style::new().bold().fg(self.bg).bg(self.accent)
        }
    }
    pub fn panel(self, name: &str) -> Block<'static> {
        let panel = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(Style::new().fg(self.edge))
            .style(Style::new().bg(self.card).fg(self.text))
            .padding(Padding::horizontal(1));
        if name.is_empty() {
            panel
        } else {
            panel.title(Line::from(format!(" {name} ")).fg(self.accent).bold())
        }
    }
    pub fn frame(self, f: &mut Frame, title: &str, hint: &str) -> Rect {
        let area = f.area();
        f.render_widget(Block::default().bg(self.bg).fg(self.text), area);
        let [head, body, foot] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .areas(area);
        let brand = Line::from(vec![
            Span::raw(" ◐ ÉCLIPSE ").style(self.selected()),
            Span::raw(format!("  {title}")).bold().fg(self.text),
        ]);
        f.render_widget(Paragraph::new(brand).bg(self.card), head);
        if area.width >= 64 {
            let tag = format!("●  CONSOLE   /   v{}  ", env!("CARGO_PKG_VERSION"));
            let tag_width = tag.chars().count() as u16;
            f.render_widget(
                Paragraph::new(tag).fg(self.ok).bg(self.card),
                Rect::new(head.right() - tag_width, head.y, tag_width, head.height),
            );
        }
        f.render_widget(
            Paragraph::new(format!(" {hint}"))
                .bg(self.card)
                .fg(self.dim),
            foot,
        );
        body
    }
}

pub(super) fn short(k: &str) -> Option<&'static str> {
    Some(match k {
        "7" => "Santé générale",
        "l" => "Supervision",
        "p" => "Performances",
        "i" => "Infrastructure",
        "2" => "Alertes",
        "n" => "Notifications",
        "j" => "Journal",
        "1" => "Analyser le Mac",
        "3" => "Créer une copie",
        "b" => "Sauvegardes",
        "v" => "Test restauration",
        "q" => "File de tâches",
        "4" => "Automatisations",
        "6" => "Maintenance",
        "5" => "Historique",
        "t" => "Tous les outils",
        "/" => "Recherche",
        "k" => "Configuration",
        "d" => "Diagnostic",
        "c" => "Apparence",
        "r" => "Actualiser",
        "f" => "Favoris",
        "0" => "Quitter",
        _ => return None,
    })
}
pub(super) fn labels(menu: &Menu, bindings: &crate::preferences::Bindings) -> Vec<String> {
    menu.iter()
        .map(|(key, title)| {
            let alias = bindings
                .iter()
                .find(|(_, k)| *k == key)
                .map(|(a, _)| format!(" · {a}"))
                .unwrap_or_default();
            let name = short(key).map(str::to_owned).unwrap_or_else(|| safe(title));
            format!("{key:>2}  {name}{alias}")
        })
        .collect()
}
pub(super) fn draw(
    f: &mut Frame,
    labels: &[String],
    commands: &[String],
    v: &View,
    s: &mut Screen,
    palette: Option<&Palette>,
) {
    let ink = v.ink;
    let hint = if s.stage.is_some() {
        "x Annuler   Tab Panneaux   q Opération"
    } else if f.area().width < 47 {
        "↑↓ ↵   Tab   ^P Palette   0 Quitter"
    } else if f.area().width < 83 {
        "↑↓ Choisir  ↵ Ouvrir  ^P Palette  0 Quitter"
    } else {
        "↑↓ Choisir   ↵ Ouvrir   Tab Panneaux   Pg↑↓ Défiler   Ctrl+P Palette   0 Quitter"
    };
    let body = ink.frame(f, "ACCUEIL", hint);
    let compact = body.width < 72 || v.mode == "2";
    let [side, desk] = if compact {
        Layout::vertical([Constraint::Percentage(45), Constraint::Percentage(55)]).areas(body)
    } else {
        Layout::horizontal([
            Constraint::Length(if v.mode == "3" { 27 } else { 30 }),
            Constraint::Fill(1),
        ])
        .areas(body)
    };
    let mut list = ListState::default().with_selected(Some(s.selected));
    let items = labels.iter().enumerate().map(|(i, label)| {
        if i != s.selected {
            if let Some((key, title)) = label.split_once("  ") {
                return ListItem::new(Line::from(vec![
                    Span::raw(key).fg(ink.accent).bold(),
                    Span::raw("  "),
                    Span::raw(title),
                ]));
            }
        }
        ListItem::new(label.as_str())
    });
    let nav = ink.panel("NAVIGATION").title_bottom(
        Line::from(format!(" {:02} / {:02} ", s.selected + 1, labels.len()))
            .right_aligned()
            .fg(ink.dim),
    );
    f.render_stateful_widget(
        List::new(items)
            .block(nav)
            .highlight_symbol("▸ ")
            .highlight_style(ink.selected()),
        side,
        &mut list,
    );
    let tall = desk.height >= 16;
    let [strap, stats, focus, action, status] = Layout::vertical([
        Constraint::Length(if tall { 2 } else { 1 }),
        Constraint::Length(if tall {
            6
        } else if desk.height >= 9 {
            3
        } else {
            0
        }),
        Constraint::Min(1),
        Constraint::Length(if desk.height >= 21 && s.stage.is_none() {
            4
        } else {
            0
        }),
        Constraint::Length(if s.stage.is_some() { 2 } else { 1 }),
    ])
    .areas(desk);
    let stamp = if v.stamp.is_empty() {
        "p puis r pour mesurer"
    } else {
        &v.stamp
    };
    f.render_widget(
        Paragraph::new(Line::from(vec![
            Span::raw("  MAC  ").fg(ink.accent).bold(),
            Span::raw(stamp).fg(ink.dim),
        ])),
        strap,
    );
    if stats.height > 0 {
        let cards = Layout::horizontal([Constraint::Fill(1); 3]).split(stats);
        for (i, (name, color)) in [("CPU", ink.accent), ("RAM", ink.hot), ("Disque", ink.ok)]
            .into_iter()
            .enumerate()
        {
            let (value, plot) = &v.metrics[i];
            let name = if i == 2 && cards[i].width < 15 {
                "DSK"
            } else {
                name
            };
            let mut rows = vec![Line::from(format!("{name} {value}")).fg(color).bold()];
            if stats.height >= 6 {
                let width = cards[i].width.saturating_sub(4) as usize;
                let chart: String = plot
                    .chars()
                    .skip(plot.chars().count().saturating_sub(width))
                    .collect();
                rows.push(
                    Line::from(if chart.is_empty() {
                        "· ".repeat(width / 2)
                    } else {
                        chart
                    })
                    .fg(color),
                );
                rows.push(Line::from(["Processeur", "Mémoire", "Stockage"][i]).fg(ink.dim));
            }
            f.render_widget(
                Paragraph::new(rows).block(ink.panel("").border_style(Style::new().fg(color))),
                cards[i],
            );
        }
    }
    let id = v.panels[s.tab];
    let (heading, detail) = match &s.category {
        Some((heading, text)) => (heading.clone(), text.as_str()),
        None => (
            format!("{} · {}/{}", TITLES[id], s.tab + 1, v.panels.len()),
            v.content[id].as_deref().unwrap_or_default(),
        ),
    };
    let mut block = ink.panel(&heading);
    if focus.width > 40 && s.category.is_none() {
        let steps: Vec<_> = v
            .panels
            .iter()
            .enumerate()
            .map(|(i, _)| {
                if i == s.tab {
                    Span::raw(" ● ").fg(ink.accent)
                } else {
                    Span::raw(" ○ ").fg(ink.dim)
                }
            })
            .collect();
        block = block.title_bottom(Line::from(steps).right_aligned());
    }
    let text = if detail.is_empty() {
        "Aucune donnée enregistrée"
    } else {
        detail
    };
    let rows = text
        .lines()
        .map(|line| Line::from(vec![Span::raw("▏ ").fg(ink.edge), Span::raw(line)]))
        .collect::<Vec<_>>();
    let inner = block.inner(focus);
    let paragraph = Paragraph::new(rows).wrap(Wrap { trim: true });
    if s.scroll > 0 {
        let last = paragraph
            .line_count(inner.width)
            .saturating_sub(inner.height as usize);
        s.scroll = last.min(s.scroll as usize) as u16;
    }
    f.render_widget(paragraph.block(block).scroll((s.scroll, 0)), focus);
    if action.height > 0 {
        f.render_widget(
            Paragraph::new(commands[s.selected].as_str())
                .wrap(Wrap { trim: true })
                .block(
                    ink.panel("Entrée · Action sélectionnée")
                        .border_style(Style::new().fg(ink.hot)),
                ),
            action,
        );
    }
    if let Some((n, name)) = &s.stage {
        f.render_widget(
            Gauge::default()
                .gauge_style(Style::new().fg(ink.accent).bg(ink.card))
                .percent(*n)
                .label(format!("{name} · {n}% · x annuler")),
            status,
        );
    } else {
        f.render_widget(
            Paragraph::new(format!("  {}", s.status)).fg(ink.dim),
            status,
        );
    }
    if let Some(p) = palette {
        p.draw(f, ink, commands);
    }
}
#[derive(Default)]
pub(crate) struct Palette {
    pub query: String,
    pub index: usize,
}
impl Palette {
    pub fn results(&self, labels: &[String]) -> Vec<usize> {
        fn normalize(s: &str) -> String {
            s.to_lowercase()
                .chars()
                .map(|ch| match ch {
                    'é' | 'è' | 'ê' | 'ë' => 'e',
                    'à' | 'â' | 'ä' => 'a',
                    'ù' | 'û' | 'ü' => 'u',
                    'î' | 'ï' => 'i',
                    'ô' | 'ö' => 'o',
                    'ç' => 'c',
                    c => c,
                })
                .collect()
        }
        let q = normalize(&self.query);
        labels
            .iter()
            .enumerate()
            .filter(|(_, l)| {
                let label = normalize(l);
                q.split_whitespace().all(|word| label.contains(word))
            })
            .map(|(i, _)| i)
            .collect()
    }
    fn draw(&self, f: &mut Frame, ink: Ink, labels: &[String]) {
        let a = f.area();
        let w = a.width.saturating_sub(4).min(68);
        let h = a.height.saturating_sub(2).min(15);
        let popup = Rect::new(a.x + (a.width - w) / 2, a.y + (a.height - h) / 2, w, h);
        let block = ink
            .panel("PALETTE DE COMMANDES")
            .border_style(Style::new().fg(ink.hot));
        let inside = block.inner(popup);
        f.render_widget(Clear, popup);
        f.render_widget(block, popup);
        let [input, rows, foot] = Layout::vertical([
            Constraint::Length(2),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .areas(inside);
        f.render_widget(
            Paragraph::new(format!("› {}▏", self.query))
                .fg(ink.accent)
                .bold(),
            input,
        );
        let results = self.results(labels);
        if results.is_empty() {
            f.render_widget(Paragraph::new("Aucune commande").fg(ink.dim), rows);
        } else {
            let mut list = ListState::default().with_selected(Some(self.index));
            let items = results.iter().map(|i| ListItem::new(labels[*i].as_str()));
            f.render_stateful_widget(
                List::new(items)
                    .highlight_symbol("▸ ")
                    .highlight_style(ink.selected()),
                rows,
                &mut list,
            );
        }
        f.render_widget(
            Paragraph::new("↑↓ Choisir   ↵ Ouvrir   Échap Fermer").fg(ink.dim),
            foot,
        );
    }
}
