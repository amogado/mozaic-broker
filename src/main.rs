use mozaic_broker::cli::{self, Ui};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let ui = Ui::nouveau();
    let rc = cli::executer(&args, &ui);
    std::process::exit(rc);
}
