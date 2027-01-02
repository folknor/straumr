// The fuzz engine supplies LLVM's coverage callbacks only in the fuzzer
// process. Keep the target and linker options for the standalone child.
pub fn child_flags(encoded: &str) -> Vec<&str> {
    let mut flags = encoded.split('\x1f').filter(|s| !s.is_empty()).peekable();
    let mut child = Vec::new();
    while let Some(flag) = flags.next() {
        if matches!(flag, "-C" | "--codegen") {
            if flags.next_if(|option| coverage(option)).is_none() {
                child.push(flag);
            }
        } else if !flag
            .strip_prefix("-C")
            .or_else(|| flag.strip_prefix("--codegen="))
            .is_some_and(coverage)
        {
            child.push(flag);
        }
    }
    child
}

fn coverage(option: &str) -> bool {
    option == "passes=sancov-module" || option.starts_with("llvm-args=-sanitizer-coverage-")
}
