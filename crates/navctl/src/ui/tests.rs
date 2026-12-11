use super::*;

#[test]
fn colour_on_tty() {
    let ui = Ui {
        out_tty: true,
        out_color: true,
        err_color: true,
    };
    assert_eq!(Ui::paint(ui.out_color, "1", "x"), "\x1b[1mx\x1b[0m");
    assert_eq!(ui.cmd("sudo navctl"), "\x1b[36msudo navctl\x1b[0m");
    let plain = Ui {
        out_tty: false,
        out_color: false,
        err_color: false,
    };
    assert_eq!(plain.cmd("a b"), "a b");
    assert_eq!(Ui::paint(false, "1", "x"), "x");
}
