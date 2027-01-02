# Changelog

All notable changes, newest first. There is no numbered release yet; the web page always shows the latest version.

## January 2027

- Working code for Hono, Ruby on Rails or Rack, PHP and Go.
- On the page: a report to copy or save, without the secret, the body or the signatures; the request as a capture file; and a comparison of two files, byte for byte.
- `verify --request-file`, and a box on the page, for a whole request: a curl command, raw HTTP or header lines.
- `listen --forward` passes each request on to your app, and `listen --status` answers with an error on purpose.
- Senders that sign with a private key: Discord, SendGrid, PayPal and the `v2a` entries of Standard Webhooks.
- Nine more senders: Square, HubSpot, Zoom, Meta and WhatsApp, LINE, Bitbucket, Linear, Notion and Dropbox.
- A new look for the page and the docs: each result is a wax seal drawn from the two signatures, with the differing bytes under a loupe. Light and dark themes, with a switch.
- The page opens on a worked example, and "Clear, use my own" empties it.
- Titles, descriptions, a preview picture and a sitemap for search engines and shared links.
- Twilio, which signs the address and the form fields.

## December 2026

- `hookwhy compare` and `hookwhy list`, capture files and body comparison on the web page.
- A second secret, to learn which of the two signed a request.
- Standard Webhooks, Svix and Paddle.
- First version: `verify`, `listen`, `replay` and `fix`, and the web page.
