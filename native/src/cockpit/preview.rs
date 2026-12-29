//! Render actual terminal buffers with synthetic values for the documentation.
use super::*;
use std::fmt::Write;

fn css(color: Color) -> String {
    match color {
        Color::Rgb(r, g, b) => format!("#{r:02x}{g:02x}{b:02x}"),
        _ => "inherit".into(),
    }
}
#[test]
#[ignore = "writes the HTML preview into docs"]
fn render_preview() {
    let mut menu = crate::admin::home_actions();
    crate::admin::sort_home(&mut menu);
    let labels = design::labels(&menu, &Default::default());
    let commands = command_labels(&menu);
    let view=View{
        panels:vec![0,1,2,3,4], mode:String::new(),
        content:[Some("Dernière analyse · 26 déc. à 14 h 32 · 2 alertes\n\nMise à jour du système disponible\nVérifier les permissions de partage\n\nDernière copie locale · 26 déc. à 12 h 00".into()),None,None,None,None],
        metrics:[("32%".into(),"▂▃▂▃▆▇▅▆▄▃▃▂▃▂▂▄▃▃".into()),("64%".into(),"▃▃▄▄▄▃▅▆▆▇▆▅▅▅▄▄▅▅".into()),("48%".into(),"▃▃▃▃▃▃▄▄▄▄▄▄▄▄▄▄▄▄".into())],
        stamp:"2026-12-26 14:36".into(),ink:Ink::new()
    };
    let detail="Mac · dernier relevé il y a 2 min\nCPU 32% · RAM 64% · disque 48% · alerte non\nEspace disponible 23001 Mio · copies locales présentes 1\nAlertes du dernier rapport 1 · tâches en échec 0\nOutils indisponibles 0 · journal vérifié\n— donnée indisponible · intégrité des copies non testée";
    let palette = Palette {
        query: "mac".into(),
        index: 0,
    };
    let mut html = String::from(
        r#"<!doctype html><html lang="fr"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Éclipse 2.0 · Aperçu</title>
<style>
body{background:#080c16;color:#e2eaf8;font:16px system-ui;margin:4vw auto;max-width:1120px;padding:0 3vw}
h1{font-size:1.55rem;font-weight:600;letter-spacing:-.03em}p{color:#9fb2cc}
label{display:inline-block;padding:.55em .85em;border-radius:8px;cursor:pointer}
input{position:absolute;opacity:0}input:checked+label{background:#00e5ff;color:#0b101d}input:focus-visible+label{outline:2px solid white}
section{display:none;overflow:auto;margin-top:1.4rem;background:#0b101d;border:1px solid #263549;border-radius:14px;padding:1.3vw}
#a:checked~.a,#b:checked~.b,#c:checked~.c,#d:checked~.d{display:block}
pre{margin:auto;width:max-content;font:clamp(10px,1.35vw,16px)/1.35 Menlo,Consolas,monospace;font-variant-ligatures:none}
</style><h1>Éclipse 2.0 · Console macOS</h1><p>Rendu du terminal avec des données de démonstration</p>
<input name="tab" type="radio" id="a" checked><label for="a">Accueil</label>
<input name="tab" type="radio" id="d"><label for="d">Santé générale</label>
<input name="tab" type="radio" id="b"><label for="b">Palette</label>
<input name="tab" type="radio" id="c"><label for="c">Compact</label>"#,
    );
    for (class, w, h) in [
        ("a", 106, 29),
        ("b", 106, 29),
        ("c", 58, 25),
        ("d", 106, 29),
    ] {
        let mut s = Screen {
            category: (class == "a").then(|| ("SANTÉ GÉNÉRALE".into(), detail.into())),
            selected: if class == "c" { 11 } else { 0 },
            tab: 0,
            scroll: 0,
            status: "/ Recherche   k Réglages   r Actualiser".into(),
            stage: (class == "c").then(|| (45, "Copie".into())),
        };
        let mut ui = Terminal::new(ratatui::backend::TestBackend::new(w, h)).unwrap();
        ui.draw(|f| {
            if class == "d" {
                return shell::demo(f, view.ink, detail);
            }
            draw(
                f,
                &labels,
                &commands,
                &view,
                &mut s,
                (class == "b").then_some(&palette),
            )
        })
        .unwrap();
        write!(html, "<section class='{class}'><pre>").unwrap();
        for row in ui.backend().buffer().content().chunks(w as usize) {
            if class != "b" {
                println!("{}", row.iter().map(|c| c.symbol()).collect::<String>());
            }
            for cells in row.chunk_by(|a, b| a.style() == b.style()) {
                let c = &cells[0];
                let weight = if c.modifier.contains(Modifier::BOLD) {
                    ";font-weight:bold"
                } else {
                    ""
                };
                let text = cells.iter().map(|c| c.symbol()).collect::<String>();
                write!(
                    html,
                    "<span style='color:{};background:{}{}'>{}</span>",
                    css(c.fg),
                    css(c.bg),
                    weight,
                    text.replace('&', "&amp;")
                        .replace('<', "&lt;")
                        .replace('>', "&gt;")
                )
                .unwrap();
            }
            html.push('\n');
        }
        html.push_str("</pre></section>");
    }
    html.push_str("</html>");
    std::fs::write("docs/apercu-2.0.html", html).unwrap();
}
