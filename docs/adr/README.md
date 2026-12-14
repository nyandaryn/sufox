# Architecture decisions

| #                                     | Decision                                                                    |
| ------------------------------------- | --------------------------------------------------------------------------- |
| [0001](0001-vault.md)                 | Where secrets live: three providers, no fallback                            |
| [0002](0002-ipc-and-identity.md)      | Two local channels; the admin channel belongs to the app the broker started |
| [0003](0003-ssh-config.md)            | SSH configuration is imported once; run time uses a verified snapshot       |
| [0004](0004-password-transport.md)    | How a sudo password reaches sudo and nothing else                           |
| [0005](0005-desktop-and-mcp.md)       | Desktop app for people, MCP and CLI for agents                              |
| [0006](0006-data-model.md)            | Request state machine, storage and recovery                                 |
| [0007](0007-restricted-and-remote.md) | Access without a password: Restricted mode and Sufox Remote                 |
| [0008](0008-arx.md)                   | Arx as a credential source                                                  |
| [0009](0009-this-computer.md)         | This computer as a host: sudo here without leaving the password around      |

Each record states the decision, why, what was rejected, and what it costs.
