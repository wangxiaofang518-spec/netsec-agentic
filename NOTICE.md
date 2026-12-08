# Notice

**Not an official Palo Alto Networks product.** NetSec-Agentic is a community / reference project built in a Palo Alto Networks lab with Claude. It is provided as-is, without warranty or support. Test it in a lab before using it anywhere near production, and prefer `AGENT_MODE=readonly` with read-only API credentials.

**Trademarks.** Palo Alto Networks, Prisma, Strata, Cortex, GlobalProtect and related names and logos are trademarks of Palo Alto Networks, Inc. Claude is a trademark of Anthropic. Amazon Web Services, AWS and Amazon Bedrock are trademarks of Amazon.com, Inc. or its affiliates; the Amazon Bedrock and AWS Cloud icons come from the official AWS Architecture Icons package. Elastic and Elasticsearch are trademarks of Elasticsearch B.V., registered in the U.S. and in other countries; the Elastic logo comes from the official Elastic brand assets. Microsoft Entra ID and Windows are trademarks of Microsoft Corporation; the Windows logo is a Microsoft-hosted asset. Microsoft Azure operated by 21Vianet (由世纪互联运营) is the Azure service in mainland China; its logo is taken unaltered from the official azure.cn website. Alibaba Cloud and 阿里云 are trademarks of Alibaba Group; the logo is taken unaltered from the official aliyun.com website. Ubuntu and the Circle of Friends logo are trademarks of Canonical Ltd. (official asset from assets.ubuntu.com, used unaltered). WorkBuddy is a product/trademark of Tencent; its icon is taken from the official WorkBuddy website. Use of these names and logos does not imply affiliation with or endorsement by their owners. Other names may be trademarks of their respective owners. Product icons under `topo/web/assets/` are used only to label the corresponding components.

**What was removed from this public copy.** This repository is generated from a private working copy by an automated, audited export:

| Removed / replaced | How |
|---|---|
| API keys, tokens, client secrets, the encrypted credential bundle | removed; templates show the variable names only |
| SSH keys and TLS certificates / private keys | removed |
| Public IP addresses | replaced with RFC 5737 documentation addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) |
| Tenant / TSG IDs, service accounts, device serial numbers | replaced with `<placeholders>` |
| Personal names in usernames and configuration object names | replaced with neutral names (e.g. `alice`, `corp-*`, `lab-*`) |
| Login credentials | no default password: set `TOPO_AUTH_PASS`, or a random one is generated at start-up |
| Private assistant notes, raw inspection logs | removed |

Private (RFC 1918) addresses and the lab's internal data-center range `172.172.0.0/16` are kept so the examples and the agent's knowledge base stay consistent.
