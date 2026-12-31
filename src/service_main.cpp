#include "av_service.h"
#include <shellapi.h>

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    int argc = 0;
    LPWSTR* argv = ::CommandLineToArgvW(::GetCommandLineW(), &argc);
    av::ServiceApp app;
    int rc = app.Run(argc, argv ? argv : nullptr);
    if (argv) ::LocalFree(argv);
    return rc;
}
