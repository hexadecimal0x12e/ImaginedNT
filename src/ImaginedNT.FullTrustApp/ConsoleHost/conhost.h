#ifndef IMAGINEDNT_CONHOST_H
#define IMAGINEDNT_CONHOST_H

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>

#define CONHOST_CLASS L"ImaginedNT.ConsoleHost"

/* ATTACH: wParam = input receiver HWND, or NULL to restore cmd input. Returns TRUE on success. */
#define CONHOST_ATTACH (WM_APP + 1)
#define CONHOST_CLEAR  (WM_APP + 2)
/* MASK: wParam != 0 masks the locally echoed input line (password entry). */
#define CONHOST_MASK   (WM_APP + 4)
/* LOCALECHO: wParam != 0 lets the window write submitted input into the history (TUI,
   where the reader does not echo).  0 is used for cmd.exe, which echoes input itself. */
#define CONHOST_LOCALECHO (WM_APP + 5)
#define CONHOST_RAW_INPUT (WM_APP + 6)

/* WM_COPYDATA: UTF-16 payload, cbData in bytes, excluding the trailing NUL.
   OUTPUT goes to conhost; INPUT goes to the attached receiver and includes CRLF.
   SCREEN replaces the history with a screen-buffer snapshot and anchors it at the top,
   which is what text-mode UIs that paint absolute cells need in a short window.
   The receiver must copy the payload before returning TRUE. */
#define CONHOST_OUTPUT 0x43480001
#define CONHOST_INPUT  0x43480002
#define CONHOST_SCREEN 0x43480003
/* KEY carries a KEY_EVENT_RECORD from conhost to the attached receiver. */
#define CONHOST_KEY    0x43480004

#endif
