import sys, time
from scapy.all import IP, TCP, send
target = sys.argv[1] if len(sys.argv) > 1 else "203.0.113.50"
print("Sending test traffic to", target)

print("1/3 Port scan (100 ports)")
send(IP(dst=target)/TCP(dport=list(range(1, 101)), flags="S"), verbose=0)
time.sleep(15)

print("2/3 Sensitive port probing (23, 445, 3389)")
send(IP(dst=target)/TCP(dport=[23, 445, 3389] * 5, flags="S"), verbose=0)
time.sleep(15)

print("3/3 SYN burst on one port")
send(IP(dst=target)/TCP(dport=80, flags="S"), count=300, verbose=0)
print("Done. Check Threat Alerts in about 10 seconds.")
