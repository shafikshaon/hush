// hushd entry point: everything lives in the Rust library.
extern int hushd_main(void);
int main(void) { return hushd_main(); }
