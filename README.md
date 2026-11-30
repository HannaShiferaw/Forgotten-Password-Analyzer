# Forgotten Password Analyzer

I made this because I wanted to know when password resets look suspicious, not just count them.

It started as a tiny server that only kept one number. Now it saves every reset with the username, the IP address and the time, and it watches for patterns. If one person asks for a lot of resets in a short time, or a lot come from one IP, or there is a sudden spike overall, it raises an alert.

You can see everything in the report, which shows the totals, the busiest users and IPs, the alerts, and the latest resets. Everything is saved in a file, so it is still there after a restart.

To run it, you need Go, then type go run ./cmd and open localhost:8080 in your browser. You can change the limits with environment variables if you want stricter or looser alerts.
