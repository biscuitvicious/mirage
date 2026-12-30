use nix::sys::wait::WaitPidFlag;

fn main() {
    let flag = WaitPidFlag::__WALL;
    println!("bits: {}", flag.bits());
}
