# radare2

## How to use r2

Open a file from the shell with `r2 <file>`. At the radare2 prompt, type
`?` for help or append `?` to a command for its options. For example, `p?`
lists print commands and `s?` explains seeking. Quit with `q`.

## Navigate and display a file

Use `s` to show the current address, `s 0x100` to seek to an offset and
`s-` to undo a seek. Use `px 32` to print a hex dump of 32 bytes or
`pd 10` to disassemble ten instructions. Append `@ 0x100` to a print command
to run it at that address without changing the current seek.

## Configuration

These eval vars can be changed with the `-e` command and commandline flag:

* anal.a2f: use the new WIP analysis algorithm (core/p/a2f), anal.depth ignored atm
* anal.arch: select the architecture to use
* anal.armthumb: aae computes arm/thumb changes (lot of false positives ahead)
* anal.autoname: speculatively set a name for the functions, may result in some false positives
* anal.bb.maxsize: maximum basic block size
* anal.brokenrefs: follow function references as well if function analysis was failed
* anal.calls: make basic af analysis walk into calls
* anal.cc: specify default calling convention
