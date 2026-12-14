# Networking and VPN guidance

Ordinary queued jobs run through the Full launcher on a local Linux Docker
Engine, either directly on Ubuntu or through Docker Desktop on Windows 11.
It applies a packet filter inside the job's network namespace. Host routing,
firewall and VPN configuration remain under the operator's control. See the
[platform guide](platforms.md) for the tested container configurations.

## What is verified, and what is not

| Situation | Status |
| --- | --- |
| Container connectivity outside the ordinary queue | Selected connections to a Compose service, a shared private namespace and the host alias have been tested on Ubuntu 22.04/24.04. Ordinary queue jobs have a separate network policy. |
| Native Runner on the host talking to the Compose-hosted Map over trusted HTTPS | Follow the [installation instructions](installation.md) to enroll the installation CA and connect over verified HTTPS. |
| Container Runner reaching a target **through a host VPN** | **Not verified.** Behavior depends on the VPN client, its routing mode and any kill-switch or firewall rules |
| Split tunnelling, DNS policy, reconnect and kill-switch behavior | **Not verified** |
| Raw-packet scan modes in the container | Unsupported. Tool processes run without Linux capabilities. |

## Choosing a Runner

- **Ordinary Full queue.** Use the [installed Full launcher](installation.md#first-assessment-walkthrough).
  Targets must be reachable from its container and permitted by its network policy.
  The policy blocks tool connections to RFC 1918, shared, benchmark and IPv6
  unique-local ranges by default. An operator can grant one queued job exact
  destination IP, TCP/UDP protocol and port tuples
  with `--network-grant`. Host addresses, metadata endpoints and the installation's
  service networks, including Map, remain blocked. Runner has a separate HTTPS
  connection to Map for queue management.
- **VPN and host keychain.** Native Runner can use the host VPN and OS keychain for
  supported native operations, including connecting to Map after
  [enrolling the platform CA](installation.md#explicit-certificate-trust). Only the
  Full launcher can start an ordinary queued job. Host reachability alone cannot
  establish whether the container can reach a VPN destination.

## Container limits to expect

- `localhost` refers to the container itself. Ordinary queued tools cannot use
  loopback or `host.docker.internal` to reach a target.
- The container does not inherit the host keychain or VPN client state.
- If the Compose subnets (see [installation](installation.md)) overlap a VPN or
  corporate network, change the subnet in the configuration rather than the VPN.
- Starting the platform never starts a scan. Jobs run only when you explicitly
  invoke `jobs run` after reviewing the queue and the engagement's scope and
  authorization.

## Reporting a networking problem

Include the Runner mode (native or container), host OS, whether a VPN was active
and its type, and the output of `vardrrunner doctor --platform --offline`. Do not
include credentials, tokens or target data you are not authorized to share.
