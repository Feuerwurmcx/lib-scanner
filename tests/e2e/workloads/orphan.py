"""Double-forks an orphan that exits after 0.5 s (its parent is gone by then,
so PID 1 must reap it). Then waits, writes every zombie process it finds in
/proc to /lsrec/run/zombies.txt and exits 5."""
import os
import time

pid = os.fork()
if pid == 0:
    if os.fork() == 0:
        time.sleep(0.5)
        os._exit(0)
    os._exit(0)
os.waitpid(pid, 0)
time.sleep(2)
zombies = []
for entry in os.listdir("/proc"):
    if not entry.isdigit():
        continue
    try:
        with open("/proc/%s/stat" % entry) as f:
            stat = f.read()
    except OSError:
        continue
    if stat[stat.rindex(")") + 2:].startswith("Z"):
        zombies.append(stat)
with open("/lsrec/run/zombies.txt", "w") as f:
    f.write("".join(z + "\n" for z in zombies))
os._exit(5)
