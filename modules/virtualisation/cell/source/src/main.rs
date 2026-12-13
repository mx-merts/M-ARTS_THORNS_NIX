// CELL - THORNS'un izole hucreleri. Kontrolu kullanicida olan distrobox:
// her hucre kapali baslar, kanallari (NET, WIN, SHR, GPU...) sen acarsin.
//   BARE zar: crun, THORNS cekirdegini paylasir.
//   WALL zar: krun, KVM microVM, kendi cekirdegi.

mod devices;
mod model;
mod ops;
mod podman;
mod store;
mod ui;

use model::{Channel, Config, Membrane, ALL};
use std::io::IsTerminal;
use store::Cell;
use ui::{bold, cyan, dim, green, pad, red, yellow};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() {
    let code = match run() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{} {e}", red("CELL:"));
            1
        }
    };
    std::process::exit(code);
}

fn run() -> Result<i32, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(first) = args.first() else { return status() };
    match first.to_ascii_uppercase().as_str() {
        "HELP" | "-H" | "--HELP" => {
            help();
            Ok(0)
        }
        "-V" | "--VERSION" | "VERSION" => {
            println!("CELL {VERSION}");
            Ok(0)
        }
        "NEW" => new(&args[1..]),
        "WAKE" => wake(pick(args.get(1), "wake")?),
        "SLEEP" => sleep(pick(args.get(1), "put to sleep")?),
        "LYSE" | "RM" => lyse(pick(args.get(1), "destroy")?),
        "TRIM" => ops::trim().map(|_| 0),
        "SPLIT" | "CLONE" => match (args.get(1), args.get(2)) {
            (Some(a), Some(b)) => ops::split(&resolve(a)?, b).map(|_| 0),
            _ => Err("usage: CELL SPLIT <cell> <new-name>".into()),
        },
        _ => {
            let cell = resolve(first)?;
            match args.get(1).map(|s| s.to_ascii_uppercase()).as_deref() {
                None | Some("WAKE") => wake(Some(cell)),
                Some("RUN") => run_cmd(cell, &args[2..]),
                Some("OPEN") => set_channels(cell, &args[2..], true),
                Some("SEAL") => set_channels(cell, &args[2..], false),
                Some("SLEEP") => sleep(Some(cell)),
                Some("LYSE") | Some("RM") => lyse(Some(cell)),
                Some("SNAP") => match args.get(2) {
                    Some(d) if d.eq_ignore_ascii_case("DROP") => match args.get(3) {
                        Some(n) => ops::snap_drop(&cell, n).map(|_| 0),
                        None => Err(format!("usage: CELL {} SNAP DROP <name>", cell.cfg.name)),
                    },
                    Some(n) => ops::snap_take(&cell, n).map(|_| 0),
                    None => ops::snap_list(&cell).map(|_| 0),
                },
                Some("RESET") => {
                    let wipe = args[2..].iter().any(|a| a == "--wipe-home");
                    let name = args[2..].iter().find(|a| !a.starts_with("--"));
                    match name {
                        Some(n) => ops::reset(&cell, n, wipe).map(|_| 0),
                        None => Err(format!("usage: CELL {} RESET <snapshot> [--wipe-home]", cell.cfg.name)),
                    }
                }
                Some("SPLIT") | Some("CLONE") => match args.get(2) {
                    Some(b) => ops::split(&cell, b).map(|_| 0),
                    None => Err(format!("usage: CELL {} SPLIT <new-name>", cell.cfg.name)),
                },
                Some("FEED") | Some("PUSH") => ops::feed(&cell, &args[2..]).map(|_| 0),
                Some("EJECT") | Some("PULL") => ops::eject(&cell, &args[2..]).map(|_| 0),
                Some("EXPORT") => ops::export(&cell, &args[2..]).map(|_| 0),
                Some("LIMIT") => ops::limit(cell, &args[2..]).map(|_| 0),
                Some("PORT") => ops::port(cell, &args[2..]).map(|_| 0),
                Some("BLACKARCH") => ops::blackarch(&cell).map(|_| 0),
                Some(v) => Err(format!("unknown command '{v}' (CELL HELP)")),
            }
        }
    }
}

fn help() {
    println!(
        "{} {VERSION} - isolated cells for THORNS

  CELL                          status table (numbered)
  CELL NEW [name BARE|WALL CH..] new cell (wizard without arguments)
  CELL WAKE [no|name]           wake + shell (second shell on an awake BARE cell)
  CELL SLEEP [no|name]          put to sleep
  CELL <cell> RUN <cmd..>       run one command
  CELL <cell> OPEN|SEAL <CH..>  open / seal channels (next wake)
  CELL <cell> SNAP [name]       take a system snapshot / list snapshots
  CELL <cell> SNAP DROP <name>  delete a snapshot (asks)
  CELL <cell> RESET <snap> [--wipe-home]   back to a snapshot (home kept)
  CELL <cell> FEED <file..>     copy files into the cell (/root)   (alias PUSH)
  CELL <cell> EJECT <path..>    copy files out to ~/Cells/<cell>    (alias PULL)
  CELL <cell> EXPORT [app] [--remove]      add an app to the menu / list
  CELL <cell> LIMIT <cpus> <ram_mib>       resources (0 = no limit on BARE)
  CELL <cell> PORT [n..] [--remove]        open a cell port on THORNS 127.0.0.1 (BARE)
  CELL <cell> BLACKARCH         add the BlackArch repository (asks to verify)
  CELL SPLIT <cell> <new>       clone a cell                        (alias CLONE)
  CELL LYSE [no|name]           destroy a cell (asks first)
  CELL TRIM                     empty the pacman caches of sleeping cells
  CELL HELP

  Membranes: BARE (crun, shares the THORNS kernel)  WALL (krun microVM, own kernel)
  Channels : NET WIN AUD MIC CAM GPU SHR BUS USB   (BARE: all but BUS; WALL: NET SHR)
  SNAP/RESET/SPLIT/FEED/EJECT/EXPORT need the cell asleep.
  Cells live in ~/.local/share/cell/<name>; SHR folder is ~/Cells/<name>.",
        bold("CELL")
    );
}

// ------------------------------------------------------------------ yardimci

/// Ad ya da durum tablosundaki numara.
fn resolve(key: &str) -> Result<Cell, String> {
    if let Ok(n) = key.parse::<usize>() {
        let mut cells = store::list()?;
        if n >= 1 && n <= cells.len() {
            return Ok(cells.swap_remove(n - 1));
        }
        return Err(format!("no cell number {n} (CELL to list)"));
    }
    store::load(key)
}

/// Arguman yoksa numarali menuden sectirir.
fn pick(arg: Option<&String>, what: &str) -> Result<Option<Cell>, String> {
    if let Some(a) = arg {
        return resolve(a).map(Some);
    }
    let mut cells = store::list()?;
    if cells.is_empty() {
        println!("no cells yet · {}", bold("CELL NEW"));
        return Ok(None);
    }
    let awake = podman::awake().unwrap_or_default();
    println!("{} - choose a cell to {what}", bold("CELL"));
    let items: Vec<String> = cells.iter().map(|c| row(c, &awake)).collect();
    match ui::select(&items, 0, "↑↓ move   1-9 jump   Enter select   q quit")? {
        Some(i) => Ok(Some(cells.swap_remove(i))),
        None => Ok(None),
    }
}

fn row(c: &Cell, awake: &std::collections::HashSet<String>) -> String {
    let state = if awake.contains(&c.cfg.name) { green("awake") } else { dim("asleep") };
    format!(
        "{} {} {} {}",
        pad(&c.cfg.name, 14),
        pad(c.cfg.membrane.name(), 5),
        pad(&state, 7),
        c.cfg.channel_list()
    )
}

fn channel_items(m: Membrane) -> Vec<ui::CheckItem> {
    ALL.iter()
        .map(|&c| {
            let warn = c.warning().map(|w| format!("   ! {w}")).unwrap_or_default();
            ui::CheckItem {
                label: format!("{}  {}{}", bold(c.code()), c.describe(), yellow(&warn)),
                locked: c.available(m).err().map(String::from),
            }
        })
        .collect()
}

/// Kanal menusu; Some(liste) = onaylandi.
fn choose_channels(cfg: &Config) -> Result<Option<Vec<Channel>>, String> {
    let mut checked: Vec<bool> = ALL.iter().map(|c| cfg.has(*c)).collect();
    if !ui::checklist(&channel_items(cfg.membrane), &mut checked)? {
        return Ok(None);
    }
    Ok(Some(ALL.iter().zip(&checked).filter(|(_, &on)| on).map(|(c, _)| *c).collect()))
}

fn parse_channels(words: &[String]) -> Result<Vec<Channel>, String> {
    words
        .iter()
        .map(|w| Channel::parse(w).ok_or_else(|| format!("unknown channel '{w}' (NET WIN AUD MIC CAM GPU SHR BUS USB)")))
        .collect()
}

// ------------------------------------------------------------------ komutlar

fn status() -> Result<i32, String> {
    let cells = store::list()?;
    println!("{} {VERSION} - cells", bold("CELL"));
    if cells.is_empty() {
        println!("  no cells yet · {}", bold("CELL NEW"));
        return Ok(0);
    }
    let awake = podman::awake().unwrap_or_default();
    let sizes = ops::sizes(&cells);
    println!(
        "  {} {} {} {} {} {}",
        dim(" #"),
        dim(&pad("NAME", 14)),
        dim(&pad("MEMB", 5)),
        dim(&pad("STATE", 7)),
        dim(&pad("SIZE", 9)),
        dim("CHANNELS")
    );
    for (i, c) in cells.iter().enumerate() {
        let size = sizes.get(&c.cfg.name).map(|b| ops::human(*b)).unwrap_or_else(|| "?".into());
        let state = if awake.contains(&c.cfg.name) { green("awake") } else { dim("asleep") };
        println!(
            "  {:>2} {} {} {} {} {}",
            i + 1,
            pad(&c.cfg.name, 14),
            pad(c.cfg.membrane.name(), 5),
            pad(&state, 7),
            pad(&size, 9),
            c.cfg.channel_list()
        );
    }
    println!("  {}", dim("CELL WAKE <no>   CELL <cell> OPEN|SEAL <CH>   CELL TRIM   CELL HELP"));
    Ok(0)
}

fn new(args: &[String]) -> Result<i32, String> {
    // Tek satir: CELL NEW ad ZAR [KANAL..]
    let (name, membrane, chans) = if args.len() >= 2 {
        let name = args[0].clone();
        model::validate_name(&name)?;
        let m = Membrane::parse(&args[1]).ok_or_else(|| format!("membrane must be BARE or WALL, not '{}'", args[1]))?;
        let ch = parse_channels(&args[2..])?;
        (name, m, Some(ch))
    } else {
        println!("{} - new cell", bold("CELL"));
        let name = match args.first() {
            Some(n) => n.clone(),
            None => ui::ask(&format!("{} Name", dim("[1/4]")), "")?,
        };
        model::validate_name(&name)?;
        if store::exists(&name)? {
            return Err(format!("cell '{name}' already exists"));
        }
        println!("{} Membrane:", dim("[2/4]"));
        let items: Vec<String> =
            [Membrane::Bare, Membrane::Wall].iter().map(|m| format!("{}  {}", bold(m.name()), m.describe())).collect();
        let Some(mi) = ui::select(&items, 1, "↑↓ move   1-2 jump   Enter select   q cancel")? else { return Ok(1) };
        let m = if mi == 0 { Membrane::Bare } else { Membrane::Wall };
        (name, m, None)
    };
    if store::exists(&name)? {
        return Err(format!("cell '{name}' already exists"));
    }
    let mut cfg = Config::new(&name, membrane);

    match chans {
        Some(ch) => {
            for c in &ch {
                c.available(membrane).map_err(|why| format!("{c} on {membrane}: {why}"))?;
            }
            cfg.set_channels(&ch);
        }
        None => {
            println!("{} Channels:", dim("[3/4]"));
            let Some(ch) = choose_channels(&cfg)? else { return Ok(1) };
            cfg.set_channels(&ch);
            if membrane == Membrane::Wall {
                let cpu = ui::ask(&format!("{} CPU", dim("[4/4]")), &cfg.cpus.to_string())?;
                let ram = ui::ask("      RAM MiB", &cfg.ram_mib.to_string())?;
                cfg.cpus = cpu.parse().map_err(|_| format!("bad CPU count '{cpu}'"))?;
                cfg.ram_mib = ram.parse().map_err(|_| format!("bad RAM '{ram}'"))?;
                if cfg.ram_mib < 512 {
                    return Err("WALL needs at least 512 MiB".into());
                }
            } else {
                let cpu = ui::ask(&format!("{} CPU (0 = all)", dim("[4/4]")), "0")?;
                let ram = ui::ask("      RAM MiB (0 = no limit)", "0")?;
                cfg.cpus = cpu.parse().map_err(|_| format!("bad CPU count '{cpu}'"))?;
                cfg.ram_mib = ram.parse().map_err(|_| format!("bad RAM '{ram}'"))?;
            }
            println!(
                "\n  {} | {} | {} | {}",
                bold(&cfg.name),
                cfg.membrane,
                cfg.channel_list(),
                cfg.resources()
            );
            if !ui::confirm("  Create?", true)? {
                return Ok(1);
            }
        }
    }

    let dir = store::base_dir()?.join(&name);
    let cell = Cell { cfg, dir };
    std::fs::create_dir_all(cell.home()).map_err(|e| format!("mkdir {}: {e}", cell.home().display()))?;
    println!("  building the cell from {} ...", cell.cfg.image);
    if let Err(e) = podman::extract(&cell.cfg.image, &cell.root(), &format!("cell-new-{name}")) {
        let _ = podman::remove_dir(&cell.dir);
        return Err(e);
    }
    ops::prefer_mirror(&cell.root());
    ops::tune_pacman(&cell.root());
    cell.save()?;
    // Imajda paket veritabani yok: ilk guncelleme (ag aciksa). Basarisiz olsa
    // da hucre kalir; elle: CELL <ad> RUN pacman -Syu
    if cell.cfg.has(Channel::Net) {
        println!("  first update (pacman -Syu) ...");
        let cmd = ["pacman", "-Syu", "--noconfirm"].iter().map(|s| s.to_string()).collect();
        let tty = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
        let ok = ops::launch_args(&cell, &podman::Mode::Cmd(cmd), tty).and_then(|s| s.wait()).map(|c| c == 0);
        if !matches!(ok, Ok(true)) {
            println!("  {}", yellow(&format!("first update failed; later: CELL {name} RUN pacman -Syu")));
        }
    }
    // Ilk temiz hal: CELL <ad> RESET clean ile her zaman buraya donulur.
    if let Err(e) = ops::snap_take(&cell, "clean") {
        println!("  {}", yellow(&format!("snapshot 'clean' failed: {e}")));
    }
    println!("{} {} created ({}) · {}", green("CELL:"), bold(&name), cell.cfg.membrane, bold(&format!("CELL WAKE {name}")));
    Ok(0)
}

fn wake(cell: Option<Cell>) -> Result<i32, String> {
    let Some(mut cell) = cell else { return Ok(1) };
    let name = cell.cfg.name.clone();

    if podman::awake()?.contains(&name) {
        return match cell.cfg.membrane {
            Membrane::Bare => {
                println!("{} {} is awake · opening another shell", cyan("CELL:"), bold(&name));
                Err(podman::exec(vec!["exec".into(), "-it".into(), cell.container(), "/bin/bash".into(), "-l".into()]))
            }
            Membrane::Wall => Err(format!(
                "{name} is awake; a WALL cell has one shell (no exec into a microVM). CELL SLEEP {name} to restart it."
            )),
        };
    }

    println!("{} {} | {} | open: {}", bold("CELL"), bold(&name), cell.cfg.membrane, cell.cfg.channel_list());
    if std::io::stdin().is_terminal() {
        let k = ui::key_choice(
            &dim("Enter = wake   e = edit for this session   s = edit and save   q = quit  "),
            &['e', 's'],
        )?;
        match k {
            None => return Ok(1),
            Some('e') | Some('s') => {
                let Some(ch) = choose_channels(&cell.cfg)? else { return Ok(1) };
                cell.cfg.set_channels(&ch);
                if k == Some('s') {
                    cell.save()?;
                    println!("  saved: {}", cell.cfg.channel_list());
                }
            }
            _ => {}
        }
    }

    let session = ops::launch_args(&cell, &podman::Mode::Shell, true)?;
    println!(
        "{} {} awake ({}, {}) · open: {}",
        green("CELL:"),
        bold(&name),
        cell.cfg.membrane,
        cell.cfg.resources(),
        cell.cfg.channel_list()
    );
    session.exec()
}

fn sleep(cell: Option<Cell>) -> Result<i32, String> {
    let Some(cell) = cell else { return Ok(1) };
    if !podman::awake()?.contains(&cell.cfg.name) {
        println!("{} {} is already asleep", dim("CELL:"), cell.cfg.name);
        return Ok(0);
    }
    podman::stop(&cell.container())?;
    println!("{} {} asleep", cyan("CELL:"), bold(&cell.cfg.name));
    Ok(0)
}

fn run_cmd(cell: Cell, cmd: &[String]) -> Result<i32, String> {
    if cmd.is_empty() {
        return Err(format!("usage: CELL {} RUN <command..>", cell.cfg.name));
    }
    let tty = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    if podman::awake()?.contains(&cell.cfg.name) {
        if cell.cfg.membrane == Membrane::Wall {
            return Err(format!("{} is awake; RUN on a WALL cell needs it asleep (no exec into a microVM)", cell.cfg.name));
        }
        let mut a = vec!["exec".to_string(), if tty { "-it".into() } else { "-i".into() }, cell.container()];
        a.extend(cmd.iter().cloned());
        return podman::run_wait(a);
    }
    ops::launch_args(&cell, &podman::Mode::Cmd(cmd.to_vec()), tty)?.wait()
}

fn set_channels(mut cell: Cell, words: &[String], open: bool) -> Result<i32, String> {
    if words.is_empty() {
        return Err(format!("usage: CELL {} {} <CH..>", cell.cfg.name, if open { "OPEN" } else { "SEAL" }));
    }
    let list = parse_channels(words)?;
    let mut now = cell.cfg.channels.clone();
    for c in list {
        if open {
            c.available(cell.cfg.membrane).map_err(|why| format!("{c} on {}: {why}", cell.cfg.membrane))?;
            if !now.contains(&c) {
                now.push(c);
            }
        } else {
            now.retain(|x| *x != c);
        }
    }
    cell.cfg.set_channels(&now);
    cell.save()?;
    let verb = if open { green("opened") } else { cyan("sealed") };
    println!("{} {} {verb} · open: {}", bold("CELL"), bold(&cell.cfg.name), cell.cfg.channel_list());
    if podman::awake().unwrap_or_default().contains(&cell.cfg.name) {
        println!("  {}", yellow("the cell is awake: this applies at the next wake"));
    }
    Ok(0)
}

fn lyse(cell: Option<Cell>) -> Result<i32, String> {
    let Some(cell) = cell else { return Ok(1) };
    let name = cell.cfg.name.clone();
    println!("{} destroy {} ({}): its system and home folder are deleted.", red("CELL:"), bold(&name), cell.dir.display());
    if !ui::confirm("  This cannot be undone. Continue?", false)? {
        return Ok(1);
    }
    if podman::awake()?.contains(&name) {
        podman::stop(&cell.container())?;
    }
    podman::remove_dir(&cell.dir)?;
    ops::export_remove_all(&name);
    println!("{} {} lysed", red("CELL:"), bold(&name));
    if let Ok(share) = cell.share() {
        if share.exists() {
            println!("  {}", dim(&format!("shared folder kept: {}", share.display())));
        }
    }
    Ok(0)
}
