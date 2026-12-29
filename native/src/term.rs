//! Original Eclipse palette and menu keys, with a line-oriented fallback.
use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    terminal,
};
use std::env;
use std::io::{self, IsTerminal, Write};

pub type Menu = Vec<(String, String)>;
pub fn entries(items: &[(&str, &str)]) -> Menu {
    items
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}
pub fn safe(text: &str) -> String {
    text.chars()
        .take(240)
        .map(|c| {
            if c.is_control()
                || matches!(c, '\u{061c}' | '\u{200b}' | '\u{200e}' | '\u{200f}' |
                '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
            {
                '?'
            } else {
                c
            }
        })
        .collect()
}
use std::sync::{OnceLock, RwLock};
type Palette = [String; 3];
static COLORS: OnceLock<RwLock<Palette>> = OnceLock::new();
pub(crate) fn palette(hex: &str) -> io::Result<Palette> {
    let mut colors = Vec::new();
    for token in hex.split_whitespace() {
        let code = token.trim_start_matches('#');
        crate::support::require(
            code.len() == 6 && code.bytes().all(|c| c.is_ascii_hexdigit()),
            "Couleur incorrecte",
        )?;
        let n =
            u32::from_str_radix(code, 16).map_err(|_| crate::support::err("Couleur incorrecte"))?;
        colors.push(format!("{};{};{}", n >> 16, (n >> 8) & 255, n & 255));
    }
    colors
        .try_into()
        .map_err(|_| crate::support::err("Trois couleurs requises"))
}
pub(crate) const DEFAULT: &str = "00E5FF 0091B4 D246FF";
pub fn colors() -> &'static RwLock<Palette> {
    COLORS.get_or_init(|| {
        let p = palette(&crate::preferences::current().theme)
            .unwrap_or_else(|_| palette(DEFAULT).unwrap());
        RwLock::new(p)
    })
}
pub fn theme() -> io::Result<()> {
    header("APPARENCE");
    let value = match select(&entries(&[
        ("1", "Éclipse · cyan et violet"),
        ("2", "Terminal · vert et menthe"),
        ("3", "Crépuscule · or et corail"),
        ("4", "Personnaliser les couleurs"),
        ("5", "Organiser les panneaux de l’accueil"),
        ("6", "Océan · bleu et sable"),
        ("7", "Ambre · orange et crème"),
        ("8", "Disposition de l’accueil"),
        ("0", "Retour"),
    ]))?
    .as_str()
    {
        "5" => return crate::cockpit::configure(),
        "6" => "56CEFF 8EC5D6 FFD190".into(),
        "7" => "FFB545 E7CFA9 FFF4DA".into(),
        "8" => return crate::cockpit::layout_menu(),
        "1" => DEFAULT.to_owned(),
        "2" => "72FF82 58BE95 B9FFDF".into(),
        "3" => "FFCD75 B09BCA FF887D".into(),
        "4" => crate::ask(
            "Titres, texte secondaire, touches · trois codes hexadécimaux séparés par des espaces",
        )?,
        _ => return Ok(()),
    };
    crate::preferences::change(|s| s.theme = value)
}
fn paint(text: &str, rgb: &str, bold: bool) -> String {
    if crate::cockpit::shell::active()
        || !io::stdout().is_terminal()
        || env::var_os("NO_COLOR").is_some()
    {
        return text.to_string();
    }
    let weight = if bold { "1;" } else { "" };
    format!("\x1b[{weight}38;2;{rgb}m{text}\x1b[0m")
}
pub fn cyan(s: &str) -> String {
    paint(s, &colors().read().unwrap()[0], true)
}
pub fn muted(s: &str) -> String {
    paint(s, &colors().read().unwrap()[1], false)
}
pub fn pink(s: &str) -> String {
    paint(s, &colors().read().unwrap()[2], true)
}
pub fn green(s: &str) -> String {
    paint(s, "57;255;20", true)
}
pub fn red(s: &str) -> String {
    paint(s, "255;45;85", true)
}
pub fn clear() {
    if io::stdout().is_terminal() {
        print!("\x1b[2J\x1b[H");
    }
}
pub fn width() -> usize {
    terminal::size().map(|x| usize::from(x.0)).unwrap_or(80)
}
pub fn header(title: &str) {
    if crate::desktop::active() {
        return crate::desktop::title(title);
    }
    if crate::cockpit::shell::active() {
        crate::cockpit::shell::title(title);
        return;
    }
    clear();
    let ok = crate::state::password_current();
    if crate::cockpit::supported() {
        let w = width().saturating_sub(1).min(120);
        println!("{}  {}", cyan(" ◐ ÉCLIPSE "), pink(&safe(title)));
        let badge = if ok {
            "● Mot de passe à jour"
        } else {
            "○ Mot de passe à revoir"
        };
        println!(
            "{}  {}",
            muted(concat!(
                "MAC  /  ",
                env!("CARGO_PKG_VERSION"),
                "   ·   Échap Retour"
            )),
            muted(badge)
        );
        println!("{}", muted(&"─".repeat(w)));
        return;
    }
    for (i, line) in include_str!("logo.txt").lines().enumerate() {
        let color = if i < 3 { cyan(line) } else { pink(line) };
        if i == 0 && width() >= 60 {
            let tag = if ok {
                "● MOT DE PASSE À JOUR"
            } else {
                "● MOT DE PASSE À REVOIR"
            };
            let space = 78usize
                .min(width())
                .saturating_sub(line.len() + tag.chars().count());
            println!(
                "{}{}{}",
                color,
                " ".repeat(space),
                if ok { green(tag) } else { red(tag) }
            );
        } else {
            println!("{color}");
        }
    }
    let shell = safe(&env::var("SHELL").unwrap_or_else(|_| "local".into()));
    println!(
        "\n  {}\n  {} {} {} {}\n  {}\n",
        cyan(title),
        muted("MAC"),
        pink(&safe(&crate::local::hostname())),
        muted("· SHELL"),
        green(&shell),
        muted(&"─".repeat(54))
    );
}
pub fn show(menu: &Menu, panel: &[String]) {
    if crate::desktop::active() {
        for s in panel {
            crate::desktop::line(s)
        }
        return;
    }
    if crate::cockpit::supported() && !menu.is_empty() {
        for line in panel {
            ui_line!("  {}", muted(&safe(line)));
        }
        return;
    }
    let split = width() >= 84 && !panel.is_empty();
    for (i, (k, v)) in menu.iter().enumerate() {
        let key = format!("[{k}]");
        let text = safe(v);
        let danger = k == "0" && v == "Quitter";
        print!(
            "  {} {}",
            if danger { red(&key) } else { pink(&key) },
            if danger {
                red(&text)
            } else {
                paint(&text, "225;245;255", false)
            }
        );
        if split && i < panel.len() {
            let pad = 45usize
                .saturating_sub(3 + key.len() + text.chars().count())
                .max(2);
            print!("{}{}", " ".repeat(pad), muted(&safe(&panel[i])));
        }
        println!();
    }
    for line in panel.iter().skip(if split { menu.len() } else { 0 }) {
        println!("  {}", safe(line));
    }
}
// Keep the report printed above the menu visible. An inline buffer avoids
// terminal cursor-position queries, including over SSH and pseudo-terminals.
pub fn choose(menu: &Menu) -> io::Result<String> {
    if crate::desktop::active() {
        return crate::desktop::input("menu", "", menu);
    }
    if menu.is_empty()
        || !io::stdin().is_terminal()
        || !io::stdout().is_terminal()
        || env::var_os("ECLIPSE_LINE_INPUT").is_some()
        || env::var("TERM").ok().as_deref() == Some("dumb")
    {
        return crate::ask("Choix").map(|s| s.to_ascii_lowercase());
    }
    let mut window = crate::cockpit::shell::Window::new()?;
    let labels: Vec<_> = menu
        .iter()
        .map(|(k, label)| format!("[{}] {}", safe(k), safe(label)))
        .collect();

    let mut typed = String::new();
    let mut index: Option<usize> = None;
    let mut filter: Option<crate::cockpit::Palette> = None;
    let answer = loop {
        if let Some(p) = &filter {
            let ids = p.results(&labels);
            let mut shown: Vec<_> = ids.iter().map(|i| labels[*i].clone()).collect();
            if shown.is_empty() {
                shown.push("Aucune commande".into());
            }
            window.render(
                &shown,
                (!ids.is_empty()).then_some(p.index),
                &format!("Filtre › {}▏ · Échap fermer", safe(&p.query)),
            )?;
        } else {
            let display = match index {
                Some(i) => labels[i].clone(),
                None if typed.is_empty() => {
                    "Choisir une action ou saisir son raccourci".to_string()
                }
                None => format!("› {typed}▏"),
            };
            window.render(&labels, index, &display)?;
        }
        let Event::Key(key) = event::read()? else {
            continue;
        };
        if key.kind == KeyEventKind::Release || window.scroll(key.code) {
            continue;
        }
        if key.code == KeyCode::F(1)
            || (key.code == KeyCode::Char('p') && key.modifiers.contains(KeyModifiers::CONTROL))
        {
            filter = if filter.is_some() {
                None
            } else {
                Some(Default::default())
            };
            continue;
        }
        if let Some(p) = &mut filter {
            let ids = p.results(&labels);
            match key.code {
                KeyCode::Esc => filter = None,
                KeyCode::Char('c' | 'd') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    break "0".into()
                }
                KeyCode::Enter if !ids.is_empty() => break menu[ids[p.index]].0.clone(),
                code => p.edit(code, ids.len()),
            }
            continue;
        }
        match key.code {
            KeyCode::Char('c' | 'd') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                break "0".into()
            }
            KeyCode::Esc if typed.is_empty() => break "0".into(),
            KeyCode::Esc => {
                index = None;
                typed.clear();
            }
            KeyCode::Enter => break index.map(|i| menu[i].0.clone()).unwrap_or(typed),
            KeyCode::Up => {
                typed.clear();
                index = Some((index.unwrap_or(0) + menu.len() - 1) % menu.len());
            }
            KeyCode::Down => {
                typed.clear();
                index = Some(index.map_or(0, |i| (i + 1) % menu.len()));
            }
            KeyCode::Backspace => {
                index = None;
                typed.pop();
            }
            KeyCode::Char(c) if c.is_ascii_graphic() && typed.len() < 16 => {
                index = None;
                typed.push(c.to_ascii_lowercase());
            }
            _ => {}
        }
    };

    Ok(answer)
}
pub fn select(menu: &Menu) -> io::Result<String> {
    show(menu, &[]);
    choose(menu)
}
pub fn pause() -> io::Result<()> {
    if crate::desktop::active() {
        return crate::desktop::input("pause", "", &[]).map(drop);
    }
    match crate::ask("Entrée") {
        Err(e) if e.kind() == io::ErrorKind::Interrupted => Ok(()),
        result => result.map(drop),
    }
}

pub fn boot() -> io::Result<()> {
    if !io::stdout().is_terminal()
        || env::var_os("NO_COLOR").is_some()
        || env::var_os("ECLIPSE_NO_ANIMATION").is_some()
        || env::var("ECLIPSE_ANIMATION").as_deref() != Ok("1")
    {
        return Ok(());
    }
    clear();
    for (i, msg) in [
        "INITIALISATION",
        "CHARGEMENT DES MODULES MAC",
        "PRÉPARATION DES EXTENSIONS",
    ]
    .iter()
    .enumerate()
    {
        print!(
            "\r  {} {} {}",
            cyan("ECLIPSE//BOOT"),
            muted(&format!("{msg:<26}")),
            green(&"█".repeat(3 + i))
        );
        io::stdout().flush()?;
        std::thread::sleep(std::time::Duration::from_millis(150));
    }
    print!("\r\x1b[2K  {} {}", green("●"), cyan("ECLIPSE PRÊT"));
    io::stdout().flush()?;
    std::thread::sleep(std::time::Duration::from_millis(180));
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn hidden_controls() {
        assert_eq!(super::safe("é\x1b\r\u{202e}\u{200b}\u{2066}🌙"), "é?????🌙");
    }
    #[test]
    fn theme_input() {
        assert_eq!(
            super::palette("#ff0000 00ff00 0000ff").unwrap()[1],
            "0;255;0"
        );
        for bad in [
            "000000 ffffff",
            "000000 ffffff 000000 000000",
            "000000 ffffff 0;0;00",
        ] {
            assert!(super::palette(bad).is_err());
        }
    }
}
