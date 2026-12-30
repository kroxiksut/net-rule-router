"""Transport Chromium's private CDP pipe over the smoke runner's stdio."""

import msvcrt
import os
import subprocess
import sys
import threading


def copy_input(destination, browser):
    try:
        with destination:
            while chunk := os.read(sys.stdin.fileno(), 65536):
                destination.write(chunk)
                destination.flush()
    except BrokenPipeError:
        pass
    finally:
        try:
            browser.wait(timeout=3)
        except subprocess.TimeoutExpired:
            browser.terminate()


def main():
    executable, *arguments = sys.argv[1:]
    msvcrt.setmode(sys.stdin.fileno(), os.O_BINARY)
    browser_input, parent_output = os.pipe()
    parent_input, browser_output = os.pipe()
    handles = [msvcrt.get_osfhandle(descriptor) for descriptor in (browser_input, browser_output)]
    startup = subprocess.STARTUPINFO(lpAttributeList={"handle_list": handles})
    try:
        for handle in handles:
            os.set_handle_inheritable(handle, True)
        with os.fdopen(parent_input, "rb", buffering=0) as source, os.fdopen(parent_output, "wb") as destination:
            try:
                browser = subprocess.Popen(
                    [executable, f"--remote-debugging-io-pipes={handles[0]},{handles[1]}", *arguments],
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    startupinfo=startup, close_fds=True, creationflags=subprocess.CREATE_NO_WINDOW,
                )
            finally:
                os.close(browser_input)
                os.close(browser_output)
            # The input thread waits for Node to close its end of stdin after Browser.close.
            threading.Thread(target=copy_input, args=(destination, browser), daemon=True).start()
            try:
                while chunk := source.read(65536):
                    sys.stdout.buffer.write(chunk)
                    sys.stdout.buffer.flush()
                return browser.wait(timeout=5)
            finally:
                if browser.poll() is None:
                    browser.terminate()
                    browser.wait(timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        print("Windows Chromium pipe could not start or shut down", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
