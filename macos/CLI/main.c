// hush (command line) entry point: everything lives in the Rust library.
extern int hush_cli_main(void);
int main(void) { return hush_cli_main(); }
