Connect the [Network](@port/right/Network) you want to measure, then select
**Check**. The node shows the current location and test, total progress, and a
report grouped by attempt. Each entry names the test and location, then lists
its measurements or the reason it failed. Changing or disconnecting the network
clears the report and cancels any active check.

Run only one NetCheck at a time. Wait for it to finish before you start another
check, even if the nodes use different upstream Network links. Their traffic can
share the same internet connection or other network resources. Parallel checks
can increase latency and reduce measured speeds, which affects both reports.

With the default configuration `{}`, NetCheck pings Frankfurt, Chicago, Prague,
Los Angeles, Mumbai, Singapore, Sydney, and a Cloudflare edge through the
selected network. It uses the second HTTP timing from each successful ping to
rank the servers. It tries the lowest-latency servers first for download and
upload, until each direction has two successful measurements. Each transfer
entry shows the ping used to select that server when one is available.

Regional targets come from
[LibreSpeed](https://librespeed.org/backend-servers/servers.php) and
[OVHcloud](https://sin1-sgp.speedtest.network.ovh.net/). These services see the
source address of the selected network.

- **Ping** sends two HTTP GET requests. Each time runs from the start of the
  request until the response headers arrive. The first includes connection
  setup. The second result shows whether the connection was reused. The server
  must return HTTP 200 or 204 with an empty body.
- **Download** reads 1 MiB from a successful GET response and measures the time
  spent reading the body.
- **Upload** sends 1 MiB of random data by POST. Timing starts when the
  connection is ready and ends when the data is written and the server replies.
  Both speeds are single-request averages in Mbit/s. The four successful
  transfers in a default run use 4 MiB of speed-test data. Failed attempts can
  use additional data.

The connection timeout defaults to 8 seconds. It applies to dialing, the TLS
handshake, and waiting for response headers. A test also has an overall time
limit of 30 seconds plus twice the connection timeout.

To use your own servers, enter a JSON object in **Test configuration**. Set
`locations` to the number of successful transfers you want in each direction.
Every resource with a ping URL gets a ping result. Ties use list order. Servers
with a failed or omitted ping remain available as fallbacks in list order. Omit
a test URL to skip that test at that resource. The example runs only ping and
download on a private server.

```json
{
  "locations": 1,
  "resources": [
    {
      "name": "Office",
      "ping": "https://probe.example.org/empty",
      "download": "https://probe.example.org/1m.bin"
    }
  ]
}
```
