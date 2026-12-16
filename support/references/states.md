# How each name is decided

classify.py applies these rules to the saved reads, in this order, and nothing else. A verdict is never broader than
what was measured: where a source was not read, the answer it would have given is NOT PROVEN, never "none".

The window is the config's `window_days` (default 30; Defender keeps 30 days, so it is never more for Defender).

## State (one per name)

1. **NO RECORD**: both DNS views were read and neither gives an address or an alias (NXDOMAIN, or no A/AAAA/CNAME).
   An answer that is only the zone's wildcard (a random name gets the same answer) counts as no record.
   One view not read and no record in the other: NOT PROVEN, not NO RECORD.
2. **DANGLING (alias)**: an alias (CNAME) whose target has no address. Whoever registers that target, or claims the
   cloud resource it names, answers for our name. This is the classic takeover, decided from DNS alone.
3. **PARKED**: one of its current addresses is announced by a domain-parking or domain-sale service (owner from public
   routing data, `parking.json`), or sits in one of its prefixes, or its alias ends in one of its domains, or the page
   it serves has a parking title (tier 2 port check). EASM's ASN list mixes old and current owners, so it is not used.
4. **ALIVE**: at least one of, inside the window:
   - Defender EASM saw a port open on the name or on one of its public addresses (its internet-side scan);
   - the port check found a port open (SYN-ACK), on an address the check can vouch for (scanning.md);
   - a managed device's connection to one of its addresses, or to its name, succeeded (Defender, ConnectionSuccess);
   - a Defender device held one of its addresses;
   - a user signed in successfully to an Entra application whose URL is this name, or a name on a certificate Defender
     EASM saw on this host inside the window.
5. **DANGLING (address)**: every address is ours (private, or inside an EASM-confirmed block), none is a third party's,
   the port check (the availability check, or an nmap tier 1) covered every one of them with its control answering for
   that kind of address every time it was checked, nothing was open, nothing refused the connection, and nothing above
   made it ALIVE. The address can be reused or taken over while the name still points at it. The claim covers the ports
   checked: the report names them. A refused connection is an answer (the host, or a firewall in front of it, still
   holds the address): that name stays NOT PROVEN, with the ports that refused.
6. **NOT PROVEN**: it resolves and nothing above decided it. The reason names what is missing: no port check of our
   address, a port check discarded or not vouched for, a third-party address (never scanned), a source not read.

## Exposure (ALIVE and NOT PROVEN names; n/a otherwise)

Defender EASM decides (the owner's choice, 2026-12-16): a scan from this Mac is not the internet's view.
- **EXTERNAL**: EASM saw a service open from the internet on the name or one of its public addresses, inside the window. The
  ports it saw open are kept with the verdict; a management port among them (SNMP, SSH, RDP and the like) is its own
  CSIRT draft.
- **INTERNAL**: no public DNS record, or public DNS gives only private addresses.
- **NOT PROVEN**: in public DNS, but EASM saw nothing open inside the window (or EASM was not read). On a third party's
  addresses (a SaaS provider) the reason says so: EASM does not scan them and this skill never does.

## IIS (ALIVE and NOT PROVEN names)

- **YES**: EASM saw an IIS web component inside the window; or the port check's service detection or Server header
  says Microsoft IIS; or Defender's software inventory has IIS on the device holding the address; or w3wp.exe (the IIS
  worker) started on it.
- **NO**: the device holding the address has a software inventory (more than zero items) with no IIS and no w3wp.exe
  in the window; or every web port that answered the tier 2 check named its server, and none is IIS; or every port
  EASM saw open from the internet inside the window has a web component EASM named inside the window, and none is
  IIS (EASM's own scan, so it speaks only for the ports EASM checks).
- **NOT PROVEN**: otherwise. When EASM named a server that is not IIS but some open port named none, the reason
  lists what EASM did name, so the reader sees what is known.

## OS and hostname (ALIVE and NOT PROVEN names)

OS, first that applies: Defender's device record for the device holding the address; the port check's OS guess at 90%
or more; the build number a Windows server gives in its NTLM answer; smb-os-discovery. Otherwise NOT PROVEN.

Hostname, every one found, each with its source; the first is shown: Defender's device name (device holding the
address); the server's own name in its NTLM answer (http-ntlm-info, rdp-ntlm-info); smb-os-discovery; PTR (internal,
then public); the certificate's common name (EASM, then the port check). A device found only by a matching name, with
the address not matched, is listed as such and never used for OS or IIS.

## Who successfully accessed it (every name that resolves)

- **Devices**: managed devices whose connection succeeded (Defender ConnectionSuccess), by address or by name, with
  the accounts that made them, the ports, the count and first and last. An address shared by several names credits
  each of them, and says it is shared.
- **Inbound**: for a host Defender watches, the source addresses whose connections it accepted.
- **Users**: successful Entra sign-ins (ResultType 0) to an application whose URL is the name -- or a name on a
  certificate Defender EASM saw on the host inside the window, said so -- per workspace, never added across workspaces
  (they can hold the same sign-in). Sign-ins are searched only through such an application: when no application names
  a host, its users are "not searched", never 0.
- **Counting connections**: a connection matched by name to an address already counted is the same event, counted once.
- Not seen, and said so every time: unmanaged devices, outside sources, and anything an application logs itself.
