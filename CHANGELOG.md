# Changelog

## [1.0.8a1](https://github.com/TigreGotico/json_database/tree/1.0.8a1) (2026-12-23)

[Full Changelog](https://github.com/TigreGotico/json_database/compare/1.0.7a1...1.0.8a1)

**Merged pull requests:**

- fix: raise when an encrypted file is damaged [\#55](https://github.com/TigreGotico/json_database/pull/55) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.0.7a1](https://github.com/TigreGotico/json_database/tree/1.0.7a1) (2026-12-23)

[Full Changelog](https://github.com/TigreGotico/json_database/compare/1.0.6a1...1.0.7a1)

**Closed issues:**

- store\(\) destroys a file that did not load [\#50](https://github.com/TigreGotico/json_database/issues/50)

**Merged pull requests:**

- fix: keep the old file when a store follows a failed load [\#53](https://github.com/TigreGotico/json_database/pull/53) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.0.6a1](https://github.com/TigreGotico/json_database/tree/1.0.6a1) (2026-12-23)

[Full Changelog](https://github.com/TigreGotico/json_database/compare/1.0.5a3...1.0.6a1)

**Closed issues:**

- A line separator character in a value makes the stored file unreadable [\#48](https://github.com/TigreGotico/json_database/issues/48)

**Merged pull requests:**

- fix: keep a store whose value holds a line separator [\#49](https://github.com/TigreGotico/json_database/pull/49) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.0.5a3](https://github.com/TigreGotico/json_database/tree/1.0.5a3) (2026-12-23)

[Full Changelog](https://github.com/TigreGotico/json_database/compare/1.0.5a2...1.0.5a3)

**Merged pull requests:**

- docs: README, docs index, navigation and agent hints [\#54](https://github.com/TigreGotico/json_database/pull/54) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.0.5a2](https://github.com/TigreGotico/json_database/tree/1.0.5a2) (2026-11-28)

[Full Changelog](https://github.com/TigreGotico/json_database/compare/1.0.5a1...1.0.5a2)

**Merged pull requests:**

- ci: add the informational docs standard check [\#46](https://github.com/TigreGotico/json_database/pull/46) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.0.5a1](https://github.com/TigreGotico/json_database/tree/1.0.5a1) (2026-10-20)

[Full Changelog](https://github.com/TigreGotico/json_database/compare/1.0.4a2...1.0.5a1)

**Merged pull requests:**

- fix: create the storage directory with exist\_ok [\#43](https://github.com/TigreGotico/json_database/pull/43) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.0.4a2](https://github.com/TigreGotico/json_database/tree/1.0.4a2) (2026-09-26)

[Full Changelog](https://github.com/TigreGotico/json_database/compare/1.0.4a1...1.0.4a2)

**Merged pull requests:**

- chore\(ci\): drop the broken Dependabot config [\#41](https://github.com/TigreGotico/json_database/pull/41) ([openvoiceos-bot](https://github.com/openvoiceos-bot))

## [1.0.4a1](https://github.com/TigreGotico/json_database/tree/1.0.4a1) (2026-08-15)

[Full Changelog](https://github.com/TigreGotico/json_database/compare/1.0.3a1...1.0.4a1)

**Merged pull requests:**

- fix: atomic writes in JsonStorage.store [\#39](https://github.com/TigreGotico/json_database/pull/39) ([JarbasAl](https://github.com/JarbasAl))

## [1.0.3a1](https://github.com/TigreGotico/json_database/tree/1.0.3a1) (2026-07-23)

[Full Changelog](https://github.com/TigreGotico/json_database/compare/1.0.2a1...1.0.3a1)

**Merged pull requests:**

- fix: JsonStorage.load\_local\(\) wipes data on a transient parse failure [\#37](https://github.com/TigreGotico/json_database/pull/37) ([JarbasAl](https://github.com/JarbasAl))

## [1.0.2a1](https://github.com/TigreGotico/json_database/tree/1.0.2a1) (2026-06-20)

[Full Changelog](https://github.com/TigreGotico/json_database/compare/1.0.1a1...1.0.2a1)

**Merged pull requests:**

- fix: derive version dynamically from version.py [\#35](https://github.com/TigreGotico/json_database/pull/35) ([JarbasAl](https://github.com/JarbasAl))

## [1.0.1a1](https://github.com/TigreGotico/json_database/tree/1.0.1a1) (2026-06-20)

[Full Changelog](https://github.com/TigreGotico/json_database/compare/1.0.0a1...1.0.1a1)

**Merged pull requests:**

- fix: pin hpm back-compat shim to a version that ships the entry point [\#33](https://github.com/TigreGotico/json_database/pull/33) ([JarbasAl](https://github.com/JarbasAl))

## [1.0.0a1](https://github.com/TigreGotico/json_database/tree/1.0.0a1) (2026-05-19)

[Full Changelog](https://github.com/TigreGotico/json_database/compare/0.10.4a2...1.0.0a1)

**Breaking changes:**

- refactor!: extract json\_database.hpm into hivemind-json-db-plugin [\#27](https://github.com/TigreGotico/json_database/pull/27) ([JarbasAl](https://github.com/JarbasAl))

## [0.10.4a2](https://github.com/TigreGotico/json_database/tree/0.10.4a2) (2026-05-19)

[Full Changelog](https://github.com/TigreGotico/json_database/compare/0.10.2a1...0.10.4a2)

**Merged pull requests:**

- ci: migrate all release/publish automation onto OpenVoiceOS/gh-automations [\#29](https://github.com/TigreGotico/json_database/pull/29) ([JarbasAl](https://github.com/JarbasAl))
- fix\(hpm\): break aliasing in JsonDB.add\_item + tests [\#26](https://github.com/TigreGotico/json_database/pull/26) ([JarbasAl](https://github.com/JarbasAl))
- fix: implement tombstone-based stable IDs and fix key resolution with case-insensitivity and improve performance [\#23](https://github.com/TigreGotico/json_database/pull/23) ([JarbasAl](https://github.com/JarbasAl))
- chore: test coverage improvements + comprehensive docs [\#21](https://github.com/TigreGotico/json_database/pull/21) ([JarbasAl](https://github.com/JarbasAl))
- chore\(deps\): update actions/setup-python action to v6 [\#20](https://github.com/TigreGotico/json_database/pull/20) ([renovate[bot]](https://github.com/apps/renovate))
- chore\(deps\): update actions/checkout action to v6 [\#17](https://github.com/TigreGotico/json_database/pull/17) ([renovate[bot]](https://github.com/apps/renovate))

## [0.10.2a1](https://github.com/TigreGotico/json_database/tree/0.10.2a1) (2025-12-20)

[Full Changelog](https://github.com/TigreGotico/json_database/compare/0.10.1...0.10.2a1)

**Merged pull requests:**

- chore: Configure Renovate [\#15](https://github.com/TigreGotico/json_database/pull/15) ([renovate[bot]](https://github.com/apps/renovate))



\* *This Changelog was automatically generated by [github_changelog_generator](https://github.com/github-changelog-generator/github-changelog-generator)*
