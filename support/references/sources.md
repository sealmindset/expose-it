# Sources, what each proves, and what closes each gap

Every source is read-only. Each script ends the threats-it way: a read either answered or it is recorded as failed,
and what it covers is NOT ASSESSED, never "none". Exit 3: stop and ask. Exit 4: a named no-access gap, the run goes on.

| Source | Script | Proves | Cannot prove | Closes the gap |
|---|---|---|---|---|
| Public DNS (DNS over HTTPS: dns.google, then Cloudflare) | dns_read.py | the name exists outside; addresses; alias chain; wildcard control; each zone's CAA record | names nobody guessed | plain DNS to outside resolvers is blocked here, so HTTPS is the only route |
| Internal DNS (the private resolver this Mac uses) | dns_read.py | the name exists inside | names nobody guessed; anything off the corporate network | run from the corporate network |
| Route 53 record list | dns_read.py (`aws_profile`) | every name in the public zone | | route53:ListHostedZonesByName and route53:ListResourceRecordSets on the hosted zone, from the AWS account owner |
| Internal zone listing | not built | every name in the internal zone | | a read-only API key for the internal DNS service (Infoblox BloxOne DDI: DNS data, read), from the DDI administrator |
| Defender EASM | easm_read.py | our confirmed address blocks; the zone's known hosts; services open from the internet (EXTERNAL); web components (IIS); certificates | anything on a third party's addresses; anything between its scans | read access to the EASM workspace |
| Address owners (RIPEstat) | owner_read.py | who announces a third-party address (PARKED) | who uses it | public data |
| Defender for Endpoint (advanced hunting, ThreatHunting.Read.All app) | defender_read.py | the device holding an address; OS; IIS installed or running; managed devices that connected; inbound sources on a watched host | unmanaged devices; outside sources; more than 30 days | the hunting app's credentials file present (its drive attached) |
| Entra applications (Graph) | entra_read.py | which application serves a host (redirect, reply, home page, login, App Proxy URLs naming the host, or a name on a certificate EASM saw on it) | hosts no application names | Application.Read.All or Directory.Read.All for App Proxy URLs |
| Entra sign-ins (Log Analytics SigninLogs) | entra_read.py | users who signed in successfully to those applications | sign-ins an application handles itself | Log Analytics Reader on the workspace |
| Port check (nmap, person-run) | scan_plan.py, scan_read.py | what answers on our addresses, as far as its controls vouch | the internet's view; third-party addresses | a run from the corporate network, where the internal control answers |
| Web server and firewall logs | not read | who reached a host from anywhere | | W3CIISLog or CommonSecurityLog collected into a workspace (neither is collected today) |

ExtraHop was not picked as a source for this skill (2026-12-16): its connection records need RevealX 360 Premium
Investigation, and its detections answer a different question.
