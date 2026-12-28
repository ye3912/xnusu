#pragma once

enum {
    XN_EXIT_OK = 0,
    XN_EXIT_USAGE = 64,
    XN_EXIT_SYSERR = 70,
    XN_EXIT_NOPERM = 77
};

int xn_service_run(void);
