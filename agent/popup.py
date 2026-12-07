"""
popup.py - what the device owner sees.

Two ways to show a request:
  * Window  : a small Approve / Deny popup (needs tkinter)
  * Console : a prompt in the terminal (used with --console, or when
              tkinter is not installed)

The code is shown ONLY here, on the target device.
"""
import queue
import threading
import time

from otp import PairingError

PURPLE_BG, PURPLE_FG = "#EEEDFE", "#3C3489"
BLUE, GREY, RED = "#378ADD", "#5F5E5A", "#A32D2D"


# ------------------------------------------------------------- window
def run_window(manager, incoming):
    import tkinter as tk

    root = tk.Tk()
    root.withdraw()

    def poll():
        try:
            req = incoming.get_nowait()
            show(req)
        except queue.Empty:
            pass
        root.after(300, poll)

    def show(req):
        win = tk.Toplevel(root)
        win.title("TrustScan: connection request")
        win.attributes("-topmost", True)
        win.resizable(False, False)
        win.configure(padx=22, pady=18)
        body = tk.Frame(win)
        body.pack()

        def clear():
            for w in body.winfo_children():
                w.destroy()

        def header():
            tk.Label(body, text="Connection request", font=("Segoe UI", 15, "bold")).pack(anchor="w")
            tk.Label(body, text=f"Device: {req['ip']}", font=("Segoe UI", 11)).pack(anchor="w", pady=(8, 0))
            tk.Label(body, text="Wants to: view installed software", font=("Segoe UI", 11)).pack(anchor="w")

        def ask():
            clear()
            header()
            tk.Label(body, text="Only approve if you expected this request.",
                     fg=GREY, font=("Segoe UI", 10)).pack(anchor="w", pady=(10, 12))
            row = tk.Frame(body)
            row.pack(fill="x")
            tk.Button(row, text="Deny", width=12, command=deny).pack(side="left", padx=(0, 8))
            tk.Button(row, text="Approve", width=12, bg=BLUE, fg="white", command=approve).pack(side="left")
            watch_pending()

        def watch_pending():
            st = manager.status(req["id"])
            if st and st["state"] == "expired":
                message("Request expired", GREY)
            elif st and st["state"] == "pending":
                win.after(1000, watch_pending)

        def deny():
            manager.deny(req["id"])
            message("Request denied. No data was shared.", RED)

        def approve():
            try:
                code = manager.approve(req["id"])
            except PairingError:
                message("This request is no longer valid.", GREY)
                return
            clear()
            header()
            tk.Label(body, text="Give this code to the person requesting access",
                     fg=GREY, font=("Segoe UI", 10)).pack(pady=(12, 4))
            tk.Label(body, text=" ".join(code), font=("Consolas", 32, "bold"),
                     bg=PURPLE_BG, fg=PURPLE_FG, padx=14, pady=6).pack(fill="x")
            timer = tk.Label(body, text="", font=("Segoe UI", 11))
            timer.pack(pady=(8, 0))
            tk.Label(body, text="Did not expect this? Close this window.",
                     fg=GREY, font=("Segoe UI", 9)).pack(pady=(6, 0))
            tick(timer)

        def tick(timer):
            info = manager.code_info(req["id"])
            if not info:
                return
            if info["state"] == "approved":
                m, s = divmod(info["seconds_left"], 60)
                timer.config(text=f"Expires in {m}:{s:02d}")
                win.after(1000, lambda: tick(timer))
            elif info["state"] == "verified":
                message("Connected. Scan in progress.", "#0F6E56")
                win.after(4000, win.destroy)
            elif info["state"] == "locked":
                message("Too many wrong codes. Request blocked.", RED)
            else:
                message("Code expired.", GREY)

        def message(text, color):
            clear()
            tk.Label(body, text=text, fg=color, font=("Segoe UI", 12, "bold")).pack(pady=14)
            tk.Button(body, text="Close", command=win.destroy).pack()

        ask()

    root.after(300, poll)
    root.mainloop()


# ------------------------------------------------------------ console
def _show_in_console(manager, req, demo):
    print("\n" + "=" * 52)
    print(" TrustScan: connection request")
    print(f" Device : {req['ip']}")
    print(" Wants to: view installed software")
    print("=" * 52)

    if demo:
        print(" [demo mode] approving automatically")
        answer = "y"
    else:
        answer = input(" Approve this request? (y/n): ").strip().lower()

    if answer != "y":
        manager.deny(req["id"])
        print(" Request denied.\n")
        return

    try:
        code = manager.approve(req["id"])
    except PairingError as exc:  # request may have expired while waiting
        print(f" Could not approve: {exc}\n")
        return

    print(f"\n   CODE:  {code}\n")
    print(" Give this code to the person requesting access.")
    print(" It expires in 2 minutes.\n")

    while True:
        info = manager.code_info(req["id"])
        if not info or info["state"] != "approved":
            print(f" Request finished ({info['state'] if info else 'gone'}).\n")
            return
        time.sleep(1)


def run_console(manager, incoming, demo=False):
    while True:
        req = incoming.get()
        threading.Thread(target=_show_in_console, args=(manager, req, demo), daemon=True).start()