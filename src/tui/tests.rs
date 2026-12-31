use super::*;
use ratatui::{Terminal, backend::TestBackend};
fn press(app: &mut App, key: KeyCode) {
    app.key(KeyEvent::new(key, KeyModifiers::NONE));
}
fn type_text(app: &mut App, text: &str) {
    for ch in text.chars() {
        press(app, KeyCode::Char(ch))
    }
}
fn screen(app: &App, width: u16, height: u16) -> String {
    let mut term = Terminal::new(TestBackend::new(width, height)).unwrap();
    term.draw(|f| app.draw(f)).unwrap();
    term.backend()
        .buffer()
        .content
        .iter()
        .map(|c| c.symbol())
        .collect()
}
#[test]
fn search_edit_and_bake() {
    let mut app = App::default();
    type_text(&mut app, "to hex");
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.recipe[0]["op"], "to_hex");
    press(&mut app, KeyCode::Tab);
    press(&mut app, KeyCode::Enter);
    app.key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
    type_text(&mut app, r#"["Colon"]"#);
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Tab);
    type_text(&mut app, "Hi");
    press(&mut app, KeyCode::F(5));
    let view = screen(&app, 110, 28);
    for item in ["Operations", "Recipe", "Input", "Output", "48:69"] {
        assert!(view.contains(item), "{item}")
    }
    press(&mut app, KeyCode::Backspace);
    assert!(!screen(&app, 110, 28).contains("48:69"));
}
#[test]
fn step_order_delete_and_small_view() {
    let mut app = App::default();
    type_text(&mut app, "to_hex");
    press(&mut app, KeyCode::Enter);
    app.key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
    type_text(&mut app, "from_hex");
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Tab);
    press(&mut app, KeyCode::Char('k'));
    assert_eq!(app.recipe[0]["op"], "from_hex");
    press(&mut app, KeyCode::Delete);
    assert_eq!(app.recipe.len(), 1);
    assert!(screen(&app, 45, 10).contains("Resize"));
    screen(&app, 1, 1);
}
#[test]
fn errors_and_binary_are_safe() {
    let mut app = App::default();
    type_text(&mut app, "from_hex");
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Tab);
    press(&mut app, KeyCode::Tab);
    type_text(&mut app, "ff00");
    press(&mut app, KeyCode::F(5));
    assert!(screen(&app, 110, 28).contains("ff 00"));
    type_text(&mut app, "x");
    press(&mut app, KeyCode::F(5));
    let view = screen(&app, 110, 28);
    assert!(view.contains("INVALID_INPUT") && !view.contains("ff 00"));
}
#[test]
fn category_and_empty_search() {
    let mut app = App::default();
    press(&mut app, KeyCode::F(2));
    assert!(
        app.matches()
            .iter()
            .all(|n| registry::lookup(n).unwrap().metadata.category == "encoding")
    );
    type_text(&mut app, "nothingmatches");
    press(&mut app, KeyCode::Enter);
    assert!(app.recipe.is_empty());
    assert!(screen(&app, 100, 25).contains("No matches"));
}

#[test]
fn save_recipe_and_export_without_clobbering() {
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("steps.json");
    let output = dir.path().join("out");
    let mut app = App {
        save: Some(dest.clone()),
        export: Some(output.clone()),
        ..Default::default()
    };
    type_text(&mut app, "from_hex");
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Tab);
    press(&mut app, KeyCode::Tab);
    type_text(&mut app, "ff00");
    press(&mut app, KeyCode::F(5));
    app.key(KeyEvent::new(KeyCode::Char('s'), KeyModifiers::CONTROL));
    assert!(dest.exists(), "{}", app.status);
    app.key(KeyEvent::new(KeyCode::Char('o'), KeyModifiers::CONTROL));
    assert_eq!(fs::read(&output).unwrap(), [255, 0]);
    let raw: Value = serde_json::from_slice(&fs::read(&dest).unwrap()).unwrap();
    assert_eq!(raw[0]["op"], "from_hex");
    engine::Plan::compile(&engine::recipe(&raw).unwrap(), 1).unwrap();
    type_text(&mut app, "00");
    press(&mut app, KeyCode::F(5));
    app.key(KeyEvent::new(KeyCode::Char('o'), KeyModifiers::CONTROL));
    assert_eq!(fs::read(output).unwrap(), [255, 0]);
}

fn ctrl(a: &mut App, c: char) {
    a.key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL));
}
fn with_step(name: &str) -> App {
    let mut a = App::default();
    type_text(&mut a, name);
    press(&mut a, KeyCode::Enter);
    press(&mut a, KeyCode::Tab);
    a
}
#[test]
fn schema_form_enum_integer_and_cancel() {
    use KeyCode::*;
    let mut a = with_step("to_hex");
    press(&mut a, Enter);
    let page = screen(&a, 100, 26);
    for label in ["delimiter", "Space", "bytes_per_line"] {
        assert!(page.contains(label), "{label}")
    }
    press(&mut a, Right);
    press(&mut a, Down);
    ctrl(&mut a, 'u');
    type_text(&mut a, "2");
    press(&mut a, Enter);
    assert_eq!(a.recipe[0]["args"], json!(["Colon", 2]));
    press(&mut a, Enter);
    press(&mut a, Right);
    press(&mut a, Esc);
    assert_eq!(a.recipe[0]["args"], json!(["Colon", 2]));
    ctrl(&mut a, 'z');
    assert_eq!(a.recipe[0]["args"], json!([]));
    ctrl(&mut a, 'y');
    assert_eq!(a.recipe[0]["args"], json!(["Colon", 2]));
}
#[test]
fn schema_boolean_defaults_and_const() {
    use KeyCode::*;
    let mut a = with_step("from_base64");
    for k in [Enter, Down, Char(' '), Down, Char(' '), Enter] {
        press(&mut a, k)
    }
    assert_eq!(a.recipe[0]["args"], json!(["A-Za-z0-9+/=", true, false]));
    let mut a = with_step("sha256");
    for k in [Enter, Char(' '), Enter] {
        press(&mut a, k)
    }
    assert_eq!(a.recipe[0]["args"], json!([true]));
}
#[test]
fn form_rejects_overflow_and_preserves_step() {
    use KeyCode::*;
    let mut a = with_step("to_hex");
    press(&mut a, Enter);
    press(&mut a, Down);
    ctrl(&mut a, 'u');
    type_text(&mut a, "99999999999999999999999999999999");
    press(&mut a, Enter);
    assert_eq!(a.recipe[0]["args"], json!([]));
    assert!(screen(&a, 100, 26).contains("Invalid"));
    press(&mut a, Esc);
    assert!(a.recipe.len() == 1);
}
#[test]
fn history_branches_and_restores_unicode() {
    use KeyCode::*;
    let mut a = with_step("trim");
    press(&mut a, Tab);
    type_text(&mut a, "你a");
    ctrl(&mut a, 'z');
    assert_eq!(a.input, "你".as_bytes());
    ctrl(&mut a, 'y');
    assert_eq!(a.input, "你a".as_bytes());
    ctrl(&mut a, 'u');
    ctrl(&mut a, 'z');
    assert_eq!(a.input, "你a".as_bytes());
    type_text(&mut a, "b");
    ctrl(&mut a, 'y');
    assert_eq!(a.input, "你ab".as_bytes());
}
#[test]
fn history_reorders_deletes_and_restores_selection() {
    use KeyCode::*;
    let mut a = with_step("to_hex");
    press(&mut a, Tab);
    press(&mut a, Tab);
    ctrl(&mut a, 'u');
    type_text(&mut a, "trim");
    press(&mut a, Enter);
    press(&mut a, Tab);
    press(&mut a, Char('k'));
    press(&mut a, Delete);
    ctrl(&mut a, 'z');
    assert_eq!(a.recipe[0]["op"], "trim");
    ctrl(&mut a, 'z');
    assert_eq!(a.step, 1);
    assert_eq!(a.recipe[1]["op"], "trim");
    ctrl(&mut a, 'z');
    assert_eq!(a.recipe.len(), 1);
    ctrl(&mut a, 'y');
    assert_eq!(a.recipe.len(), 2);
}
#[test]
fn help_is_modal_and_restores_edit() {
    use KeyCode::*;
    let mut a = with_step("to_hex");
    press(&mut a, Enter);
    press(&mut a, Right);
    press(&mut a, F(1));
    let help = screen(&a, 80, 24);
    for word in ["Shortcuts", "Ctrl+Z", "Ctrl+Y", "F6", "Mouse"] {
        assert!(help.contains(word), "{word}")
    }
    press(&mut a, Delete);
    assert!(!a.key(KeyEvent::new(Esc, KeyModifiers::NONE)));
    press(&mut a, Enter);
    assert_eq!(a.recipe[0]["args"][0], "Colon");
    assert!(!screen(&a, 80, 24).contains("Shortcuts"));
}

fn mouse(a: &mut App, x: u16, y: u16, kind: MouseEventKind) {
    a.mouse(
        MouseEvent {
            kind,
            column: x,
            row: y,
            modifiers: KeyModifiers::NONE,
        },
        Rect::new(0, 0, 100, 26),
    )
}
#[test]
fn mouse_uses_visible_rows_and_respects_modal() {
    let mut a = App::default();
    let click = MouseEventKind::Down(MouseButton::Left);
    mouse(&mut a, 5, 7, click);
    assert_eq!(a.recipe[0]["op"], "to_hex");
    mouse(&mut a, 34, 2, click);
    assert!(a.focus == Focus::Recipe);
    mouse(&mut a, 80, 4, click);
    type_text(&mut a, "A");
    assert_eq!(a.input, b"A");
    for _ in 0..18 {
        mouse(&mut a, 4, 7, MouseEventKind::ScrollDown)
    }
    let screen_before = screen(&a, 100, 26);
    mouse(&mut a, 4, 5, click);
    let added = a.recipe[1]["op"].as_str().unwrap();
    assert_ne!(added, "to_base64");
    assert!(screen_before.contains(added));
    press(&mut a, KeyCode::F(1));
    mouse(&mut a, 4, 6, click);
    assert_eq!(a.recipe.len(), 2);
    a.mouse(
        MouseEvent {
            kind: click,
            column: 1,
            row: 1,
            modifiers: KeyModifiers::NONE,
        },
        Rect::new(0, 0, 2, 2),
    );
}
#[test]
fn live_preview_coalesces_edits_and_ignores_stale_jobs() {
    let mut a = with_step("to_hex");
    press(&mut a, KeyCode::Tab);
    type_text(&mut a, "a");
    assert!(a.due_job(Instant::now()).is_none());
    let later = || Instant::now() + Duration::from_secs(1);
    let old = a.due_job(later()).unwrap();
    type_text(&mut a, "bc");
    a.finish(old.run());
    assert!(a.output.is_none());
    let current = a.due_job(later()).unwrap();
    a.finish(current.run());
    assert_eq!(a.output.as_ref().unwrap().0, b"61 62 63");
    assert!(a.due_job(later()).is_none());
    ctrl(&mut a, 'z');
    assert!(a.output.is_none());
    let new = a.due_job(later()).unwrap();
    a.finish(new.run());
    assert_eq!(a.output.unwrap().0, b"61 62");
}
#[test]
fn live_toggle_errors_and_limits() {
    let mut a = with_step("from_hex");
    press(&mut a, KeyCode::Tab);
    let later = || Instant::now() + Duration::from_secs(1);
    press(&mut a, KeyCode::F(6));
    type_text(&mut a, "ff");
    assert!(a.due_job(later()).is_none());
    press(&mut a, KeyCode::F(5));
    assert_eq!(a.output.as_ref().unwrap().0, [255]);
    press(&mut a, KeyCode::F(6));
    type_text(&mut a, "q");
    let job = a.due_job(later()).unwrap();
    a.finish(job.run());
    assert!(a.output.is_none() && a.status.contains("INVALID_INPUT"));
    press(&mut a, KeyCode::Backspace);
    a.max_output = 0;
    let job = a.due_job(later()).unwrap();
    a.finish(job.run());
    assert!(a.status.contains("LIMIT_EXCEEDED"));
}

#[test]
fn mouse_form_footer_header_and_delete() {
    let mut a = with_step("to_hex");
    let left = MouseEventKind::Down(MouseButton::Left);
    mouse(&mut a, 37, 20, left);
    assert!(a.form.is_some());
    mouse(&mut a, 32, 8, left);
    mouse(&mut a, 32, 9, MouseEventKind::ScrollUp);
    mouse(&mut a, 20, 17, left);
    assert_eq!(a.recipe[0]["args"], json!(["Colon", 1]));
    mouse(&mut a, 53, 0, left);
    assert!(!a.live);
    mouse(&mut a, 9, 0, left);
    assert!(a.help);
    mouse(&mut a, 9, 0, left);
    mouse(&mut a, 34, 2, MouseEventKind::Down(MouseButton::Right));
    assert!(a.recipe.is_empty());
    ctrl(&mut a, 'z');
    assert_eq!(a.recipe[0]["args"], json!(["Colon", 1]));
}
#[test]
fn raw_editor_and_bounded_undo() {
    let mut a = with_step("to_hex");
    press(&mut a, KeyCode::F(4));
    ctrl(&mut a, 'u');
    type_text(&mut a, r#"["None",3]"#);
    press(&mut a, KeyCode::Enter);
    assert_eq!(a.recipe[0]["args"], json!(["None", 3]));
    press(&mut a, KeyCode::Tab);
    type_text(&mut a, &"x".repeat(72));
    for _ in 0..100 {
        ctrl(&mut a, 'z')
    }
    assert_eq!(a.input.len(), 8);
}
#[test]
fn all_registered_parameter_forms_compile() {
    for &name in registry::names().unwrap() {
        let mut app = App {
            focus: Focus::Recipe,
            recipe: vec![json!({"op":name})],
            ..Default::default()
        };
        let args = engine::describe(name).unwrap()["arg_order"]
            .as_array()
            .unwrap()
            .len();
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.form.is_some(), args > 0, "{name}");
        if args > 0 {
            press(&mut app, KeyCode::Enter);
            assert_eq!(app.recipe[0]["args"].as_array().unwrap().len(), args);
            compile(&app.recipe, 1).unwrap();
        }
    }
}

fn editor(s: &str) -> App {
    let mut a = App {
        focus: Focus::Input,
        ..Default::default()
    };
    for c in s.chars() {
        press(
            &mut a,
            if c == '\n' {
                KeyCode::Enter
            } else {
                KeyCode::Char(c)
            },
        )
    }
    a
}
fn shift(a: &mut App, k: KeyCode) {
    a.key(KeyEvent::new(k, KeyModifiers::SHIFT));
}
#[test]
fn cursor_graphemes_and_selection() {
    use KeyCode::*;
    let mut a = editor("你e\u{301}👩‍💻Z");
    press(&mut a, Left);
    press(&mut a, Backspace);
    assert_eq!(a.input, "你e\u{301}Z".as_bytes());
    shift(&mut a, Left);
    type_text(&mut a, "好");
    assert_eq!(a.input, "你好Z".as_bytes());
    press(&mut a, Home);
    press(&mut a, Delete);
    assert_eq!(a.input, "好Z".as_bytes());
    ctrl(&mut a, 'a');
    type_text(&mut a, "x");
    assert_eq!(a.input, b"x");
}
#[test]
fn vertical_motion_and_multiline_selection() {
    use KeyCode::*;
    let mut a = editor("abc\nx\nabc");
    press(&mut a, Up);
    press(&mut a, Up);
    type_text(&mut a, "!");
    assert_eq!(a.input, b"abc!\nx\nabc");
    shift(&mut a, Down);
    shift(&mut a, End);
    press(&mut a, Delete);
    assert_eq!(a.input, b"abc!\nabc");
    ctrl(&mut a, 'z');
    type_text(&mut a, "?");
    assert_eq!(a.input, b"abc!?\nabc");
}
#[test]
fn clipboard_cut_paste_undo_and_limits() {
    let mut a = editor("a\n你");
    ctrl(&mut a, 'a');
    assert!(!a.key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)));
    press(&mut a, KeyCode::End);
    ctrl(&mut a, 'v');
    assert_eq!(a.input, "a\n你a\n你".as_bytes());
    ctrl(&mut a, 'z');
    assert_eq!(a.input, "a\n你".as_bytes());
    ctrl(&mut a, 'a');
    ctrl(&mut a, 'x');
    assert!(a.input.is_empty());
    a.max_input = 1;
    ctrl(&mut a, 'v');
    assert!(a.input.is_empty());
    a.max_input = 100;
    ctrl(&mut a, 'v');
    assert_eq!(a.input, "a\n你".as_bytes());
}
#[test]
fn views_leave_bytes_and_recipe_untouched() {
    let mut a = with_step("json_minify");
    press(&mut a, KeyCode::Tab);
    type_text(&mut a, r#"{"a":1}"#);
    press(&mut a, KeyCode::F(5));
    let before = (a.input.clone(), a.output.clone(), a.revision);
    for (k, label) in [(7, "Input"), (8, "Output")] {
        for mode in ["hex", "text", "json"] {
            press(&mut a, KeyCode::F(k));
            assert!(screen(&a, 110, 28).contains(&format!("{label} · {mode}")));
        }
    }
    assert!(screen(&a, 110, 28).contains("\"a\": 1"));
    assert_eq!(before, (a.input, a.output, a.revision));
}
#[test]
fn disabled_steps_skip_and_undo() {
    let mut a = with_step("from_hex");
    a.input = b"not hex".to_vec();
    press(&mut a, KeyCode::Char(' '));
    press(&mut a, KeyCode::F(5));
    assert_eq!(a.recipe[0]["disabled"], true);
    assert_eq!(a.output.as_ref().unwrap().0, b"not hex");
    ctrl(&mut a, 'z');
    press(&mut a, KeyCode::F(5));
    assert!(a.status.contains("INVALID_INPUT"));
}
#[test]
fn file_dialog_save_open_and_confirm() {
    use KeyCode::*;
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("配方.json");
    let mut a = with_step("trim");
    press(&mut a, Char(' '));
    press(&mut a, F(9));
    ctrl(&mut a, 'u');
    type_text(&mut a, p.to_str().unwrap());
    press(&mut a, Enter);
    assert!(p.exists(), "{}", screen(&a, 110, 28));
    let saved = fs::read(&p).unwrap();
    ctrl(&mut a, 'n');
    assert!(a.recipe.is_empty());
    press(&mut a, F(3));
    ctrl(&mut a, 'u');
    type_text(&mut a, p.to_str().unwrap());
    press(&mut a, Enter);
    assert_eq!(a.recipe[0]["disabled"], true);
    a.focus = Focus::Recipe;
    press(&mut a, Char(' '));
    ctrl(&mut a, 's');
    assert_eq!(saved, fs::read(&p).unwrap());
    press(&mut a, Esc);
    assert_eq!(saved, fs::read(&p).unwrap());
    ctrl(&mut a, 's');
    press(&mut a, Char('y'));
    assert_ne!(saved, fs::read(p).unwrap());
}
#[test]
fn failed_open_preserves_recipe_and_dirty_new_can_cancel() {
    let mut a = with_step("trim");
    let old = a.recipe.clone();
    press(&mut a, KeyCode::F(3));
    ctrl(&mut a, 'u');
    type_text(&mut a, "missing-recipe.json");
    press(&mut a, KeyCode::Enter);
    assert!(screen(&a, 110, 28).contains("IO"));
    press(&mut a, KeyCode::Esc);
    ctrl(&mut a, 'n');
    assert_eq!(a.recipe, old);
    press(&mut a, KeyCode::Esc);
    assert_eq!(a.recipe, old);
}

#[test]
fn paste_crlf_and_mouse_select_wide_text() {
    let mut a = editor("");
    a.paste("你abc\r\nxyz");
    assert_eq!(a.input, "你abc\r\nxyz".as_bytes());
    press(&mut a, KeyCode::Home);
    press(&mut a, KeyCode::Backspace);
    assert_eq!(a.input, "你abcxyz".as_bytes());
    ctrl(&mut a, 'z');
    mouse(&mut a, 65, 2, MouseEventKind::Down(MouseButton::Left));
    mouse(&mut a, 65, 3, MouseEventKind::Drag(MouseButton::Left));
    ctrl(&mut a, 'c');
    assert_eq!(a.clipboard.read().unwrap(), "abc\r\nxy");
    type_text(&mut a, "!");
    assert_eq!(a.input, "你!z".as_bytes());
    ctrl(&mut a, 'z');
    ctrl(&mut a, 'z');
    assert!(a.input.is_empty());
}
#[test]
fn binary_view_is_read_only_and_output_copy_uses_selected_format() {
    let mut a = editor("");
    a.input = vec![0, 1, 2];
    type_text(&mut a, "q");
    assert_eq!(a.input, [0, 1, 2]);
    a.output = Some((vec![255, 0], false));
    ctrl(&mut a, 'b');
    assert_eq!(a.clipboard.read().unwrap(), "ff 00");
    for _ in 0..3 {
        press(&mut a, KeyCode::F(8))
    }
    assert!(screen(&a, 110, 28).contains("INVALID_INPUT"));
    assert_eq!(a.output.unwrap().0, [255, 0]);
}
#[test]
fn file_browser_and_dirty_confirm() {
    use KeyCode::*;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("example.json");
    fs::write(&path, br#"[{"op":"uppercase"}]"#).unwrap();
    let mut a = with_step("trim");
    press(&mut a, F(3));
    a.paste(dir.path().to_str().unwrap());
    press(&mut a, Enter);
    assert!(screen(&a, 110, 28).contains("example.json"));
    press(&mut a, Down);
    press(&mut a, Down);
    press(&mut a, Enter);
    assert_eq!(a.recipe[0]["op"], "trim");
    press(&mut a, Char('y'));
    assert_eq!(a.recipe[0]["op"], "uppercase");
    assert!(!a.dirty());
    press(&mut a, Char(' '));
    assert!(screen(&a, 110, 28).contains("Recipe *"));
    assert!(!a.key(KeyEvent::new(Esc, KeyModifiers::NONE)));
    assert!(screen(&a, 110, 28).contains("Discard"));
    press(&mut a, Char('n'));
    assert!(a.dirty());
}
#[test]
fn output_scroll_clamped() {
    let mut a = editor("abc");
    a.output = Some((b"hello".to_vec(), true));
    press(&mut a, KeyCode::PageDown);
    assert!(screen(&a, 110, 28).contains("hello"));
}

#[test]
fn free_text_parameters_accept_literal_keys_and_paste() {
    use KeyCode::*;
    let mut a = with_step("regular_expression");
    press(&mut a, Enter);
    ctrl(&mut a, 'u');
    type_text(&mut a, "[a-z ]+x");
    press(&mut a, Backspace);
    a.paste(r"\d");
    press(&mut a, Tab);
    press(&mut a, Char(' '));
    press(&mut a, Enter);
    assert_eq!(a.recipe[0]["args"], json!([r"[a-z ]+\d", true]));
}

#[test]
fn flow_preview_and_file_formats() {
    let mut app = editor("ab\ncd");
    app.recipe = vec![
        json!({"op":"fork"}),
        json!({"op":"reverse"}),
        json!({"op":"merge"}),
        json!({"op":"uppercase"}),
    ];
    press(&mut app, KeyCode::F(5));
    let s = screen(&app, 125, 32);
    assert!(s.contains("BA") && s.contains("DC"));
    let mut a = with_step("yaml_to_json");
    press(&mut a, KeyCode::Enter);
    press(&mut a, KeyCode::Char(' '));
    press(&mut a, KeyCode::Enter);
    assert_eq!(a.recipe[0]["args"], json!([true]));
}

#[test]
fn category_hint_in_search() {
    let mut app = App::default();
    type_text(&mut app, "sha256");
    assert!(screen(&app, 145, 35).contains("chef hash --algorithm sha256"));
}

#[test]
fn new_archive_and_encoding_forms() {
    let mut a = App::default();
    type_text(&mut a, "bzip2_compress");
    assert!(screen(&a, 150, 40).contains("chef compress --format bzip2"));
    let mut a = with_step("encode_text");
    press(&mut a, KeyCode::Enter);
    press(&mut a, KeyCode::Right);
    press(&mut a, KeyCode::Enter);
    assert_eq!(a.recipe[0]["args"][0], "UTF-16LE");
}

#[test]
fn new_digest_and_record_selectors() {
    let mut a = App::default();
    type_text(&mut a, "parse_udp");
    assert!(screen(&a, 150, 40).contains("chef analyze --type parse_udp"));
    let mut a = with_step("parse_udp");
    press(&mut a, KeyCode::Enter);
    press(&mut a, KeyCode::Right);
    press(&mut a, KeyCode::Enter);
    assert_eq!(a.recipe[0]["args"][0], "Raw");
}
#[test]
fn image_form() {
    let mut a = App::default();
    type_text(&mut a, "flip_image");
    assert!(screen(&a, 150, 40).contains("chef image --action flip"));
    let mut a = with_step("flip_image");
    press(&mut a, KeyCode::Enter);
    press(&mut a, KeyCode::Right);
    press(&mut a, KeyCode::Enter);
    assert_eq!(a.recipe[0]["args"][0], "Vertical");
}
#[test]
fn image_numeric_forms() {
    for (name, i, value) in [
        ("image_brightness_contrast", 0, "-25"),
        ("sharpen_image", 1, "1.5"),
        ("xor", 0, "ff"),
    ] {
        let mut a = with_step(name);
        press(&mut a, KeyCode::Enter);
        if i == 1 {
            press(&mut a, KeyCode::Down)
        }
        ctrl(&mut a, 'u');
        type_text(&mut a, value);
        press(&mut a, KeyCode::Enter);
        let expected = if name == "xor" {
            serde_json::json!(value)
        } else {
            serde_json::from_str(value).unwrap()
        };
        assert_eq!(a.recipe[0]["args"][i], expected);
    }
}

#[test]
fn extracted_selectors() {
    let mut a = with_step("lzstring_compress");
    press(&mut a, KeyCode::Enter);
    press(&mut a, KeyCode::Right);
    press(&mut a, KeyCode::Enter);
    assert_eq!(a.recipe[0]["args"][0], "Base64");
    let mut b = App::default();
    type_text(&mut b, "css_minify");
    assert!(screen(&b, 155, 42).contains("chef code --action css_minify"));
}

#[test]
fn crypto_selectors() {
    let mut app = App::default();
    type_text(&mut app, "aes_encrypt");
    assert!(screen(&app, 155, 42).contains("chef crypto --action aes_encrypt"));
    let mut a = with_step("aes_encrypt");
    press(&mut a, KeyCode::Enter);
    type_text(&mut a, "example");
    press(&mut a, KeyCode::Enter);
    assert_eq!(a.recipe[0]["args"][0], "example");
}
#[test]
fn public_key_selectors() {
    for (name, cat) in [
        ("rsa_sign", "crypto"),
        ("pgp_encrypt", "crypto"),
        ("disassemble_arm", "code"),
        ("optical_character_recognition", "image"),
    ] {
        let mut app = App::default();
        type_text(&mut app, name);
        let rendered = screen(&app, 160, 42);
        // The About panel wraps long operation names onto a second line.
        assert!(rendered.contains(&format!("chef {cat} --action")), "{name}");
        assert!(
            screen(&app, 240, 42).contains(&format!("chef {cat} --action {name}")),
            "{name}"
        );
    }
}

#[test]
fn explicit_only_previews() {
    for n in [
        "http_request",
        "dns_over_https",
        "sleep",
        "yara_rules",
        "argon2_compare",
        "bcrypt_compare",
    ] {
        let mut a = with_step(n);
        a.live = true;
        a.invalidate();
        assert!(a.deadline.is_none(), "{n}");
        assert!(a.status.contains("F5"));
    }
}
