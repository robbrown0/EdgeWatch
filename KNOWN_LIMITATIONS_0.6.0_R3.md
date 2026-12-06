# Known Limitations, EdgeWatch 0.6.0 R3

R3 continues to use bounded five-second polling rather than WebSockets. A maximum of 50 grouped activity results is returned per request, with cursor pagination used to catch up after larger bursts.

Detailed evidence is loaded separately when an administrator selects an IP.
