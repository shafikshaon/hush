// Hush.app entry point: everything lives in the Rust library.
extern int hush_app_main(void);
int main(void) { return hush_app_main(); }
