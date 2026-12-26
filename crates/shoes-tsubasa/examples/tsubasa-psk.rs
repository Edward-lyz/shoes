//! Offline provisioning for small devices. Read one password from stdin.
//! Redirect stdout to a private file and handle its contents as credentials.
use std::io::{self, IsTerminal, Write};
use zeroize::Zeroizing;

fn main() -> io::Result<()> {
    if io::stdin().is_terminal() || io::stdout().is_terminal() {
        return Err(io::Error::other(
            "redirect password input and key output to protected files",
        ));
    }
    let mut line = Zeroizing::new(String::new());
    io::stdin().read_line(&mut line)?;
    let key = shoes_tsubasa::derive_psk(line.trim_end_matches(['\r', '\n']).as_bytes())?;
    let mut out = io::stdout().lock();
    for byte in key.iter() {
        write!(out, "{byte:02x}")?;
    }
    writeln!(out)
}
