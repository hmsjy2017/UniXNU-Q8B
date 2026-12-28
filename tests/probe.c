/* Minimal macOS executable for the Q8B dyld lookup test. No system headers required. */
__attribute__((used)) static const char probe[] = "Q8B Mach-O probe v0.9.0-beta.3";

int
main(void)
{
    return 0;
}
