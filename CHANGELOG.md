# Changelog

## [11.1.14](https://github.com/jainal09/envdrift/compare/v11.1.13...v11.1.14) (2026-12-14)


### Bug Fixes

* **diff:** mask a sensitive AliasPath field's nested variable, and flag it in the checks ([#1180](https://github.com/jainal09/envdrift/issues/1180)) ([bbead32](https://github.com/jainal09/envdrift/commit/bbead32dc43901f2229ac8d13d1017783d0b428e))
* **git:** keep GIT_INTERNAL_SUPER_PREFIX from the git that hook lookups run ([#1169](https://github.com/jainal09/envdrift/issues/1169)) ([bbead32](https://github.com/jainal09/envdrift/commit/bbead32dc43901f2229ac8d13d1017783d0b428e))
* **guard:** give git-secrets its patterns in a spelling macOS's git grep reads ([#1199](https://github.com/jainal09/envdrift/issues/1199)) ([bbead32](https://github.com/jainal09/envdrift/commit/bbead32dc43901f2229ac8d13d1017783d0b428e))
* **guard:** judge a Kingfisher history finding by its file in the commit it names ([#1047](https://github.com/jainal09/envdrift/issues/1047)) ([7626813](https://github.com/jainal09/envdrift/commit/7626813002db1f3a9138bab7aa827e10aa9e4740))
* **guard:** read the git history in a Kingfisher history scan, from the repository's root ([7626813](https://github.com/jainal09/envdrift/commit/7626813002db1f3a9138bab7aa827e10aa9e4740))
* **guard:** report the findings of a Kingfisher scan that validated a secret as live ([7626813](https://github.com/jainal09/envdrift/commit/7626813002db1f3a9138bab7aa827e10aa9e4740))
* **hooks:** check every pushed commit for plaintext env files in pre-push ([#1168](https://github.com/jainal09/envdrift/issues/1168)) ([bbead32](https://github.com/jainal09/envdrift/commit/bbead32dc43901f2229ac8d13d1017783d0b428e))
* **install:** quote the agent's path in the commands install agent prints ([#1175](https://github.com/jainal09/envdrift/issues/1175)) ([bbead32](https://github.com/jainal09/envdrift/commit/bbead32dc43901f2229ac8d13d1017783d0b428e))
* **sops:** look for the sops binary without creating ~/.local/bin or failing on the home ([#1185](https://github.com/jainal09/envdrift/issues/1185)) ([bbead32](https://github.com/jainal09/envdrift/commit/bbead32dc43901f2229ac8d13d1017783d0b428e))
* **sync:** say why a --check-decryption test failed, not a bare "Decryption: FAILED" ([#1192](https://github.com/jainal09/envdrift/issues/1192)) ([bbead32](https://github.com/jainal09/envdrift/commit/bbead32dc43901f2229ac8d13d1017783d0b428e))
* **validate:** do not show a --fix default the app holds unvalidated in another type ([03eff52](https://github.com/jainal09/envdrift/commit/03eff52e38e2c9e15f95a06285ffb5fcdd0f65e2))
* **validate:** fail a deeply nested JSON value instead of crashing ([#1201](https://github.com/jainal09/envdrift/issues/1201)) ([03eff52](https://github.com/jainal09/envdrift/commit/03eff52e38e2c9e15f95a06285ffb5fcdd0f65e2))
* **validate:** fail an empty prefixed extra under dotenv_filtering="match_prefix" ([03eff52](https://github.com/jainal09/envdrift/commit/03eff52e38e2c9e15f95a06285ffb5fcdd0f65e2))
* **validate:** give no field the value of a name dotenv_filtering drops ([03eff52](https://github.com/jainal09/envdrift/commit/03eff52e38e2c9e15f95a06285ffb5fcdd0f65e2))
* **validate:** honor dotenv_filtering in the extra-variable check ([#1166](https://github.com/jainal09/envdrift/issues/1166)) ([03eff52](https://github.com/jainal09/envdrift/commit/03eff52e38e2c9e15f95a06285ffb5fcdd0f65e2))
* **validate:** keep a carriage return in a --fix default, as its escape ([03eff52](https://github.com/jainal09/envdrift/commit/03eff52e38e2c9e15f95a06285ffb5fcdd0f65e2))
* **validate:** keep the friendly scalar messages for the built-in scalar types ([03eff52](https://github.com/jainal09/envdrift/commit/03eff52e38e2c9e15f95a06285ffb5fcdd0f65e2))
* **validate:** quote a --fix default that python-dotenv reads otherwise when bare ([03eff52](https://github.com/jainal09/envdrift/commit/03eff52e38e2c9e15f95a06285ffb5fcdd0f65e2))
* **validate:** show a --fix default only as the model's own configuration reads it back ([03eff52](https://github.com/jainal09/envdrift/commit/03eff52e38e2c9e15f95a06285ffb5fcdd0f65e2))
* **validate:** write --fix defaults as text the app reads back ([#1165](https://github.com/jainal09/envdrift/issues/1165)) ([03eff52](https://github.com/jainal09/envdrift/commit/03eff52e38e2c9e15f95a06285ffb5fcdd0f65e2))
* **vault-pull:** make git ignore the keys file it writes the private key to ([#1176](https://github.com/jainal09/envdrift/issues/1176)) ([bbead32](https://github.com/jainal09/envdrift/commit/bbead32dc43901f2229ac8d13d1017783d0b428e))


### Documentation

* **agents:** fix bugs found along the way in the same PR, and settle on one bot review ([bbead32](https://github.com/jainal09/envdrift/commit/bbead32dc43901f2229ac8d13d1017783d0b428e))
* **validate:** list the schema shapes validate cannot judge, as known limits ([03eff52](https://github.com/jainal09/envdrift/commit/03eff52e38e2c9e15f95a06285ffb5fcdd0f65e2))

## [11.1.13](https://github.com/jainal09/envdrift/compare/v11.1.12...v11.1.13) (2026-12-09)


### Bug Fixes

* **dotenvx:** decrypt a file whose name ends with whitespace ([6e72910](https://github.com/jainal09/envdrift/commit/6e729105cd74d636cf72f64342c5d13040fcdea1))
* **encrypt:** keep every line python-dotenv reads when rewriting a key header ([6e72910](https://github.com/jainal09/envdrift/commit/6e729105cd74d636cf72f64342c5d13040fcdea1))
* **encrypt:** keep the leading space of a path dotenvx and .gitignore read ([6e72910](https://github.com/jainal09/envdrift/commit/6e729105cd74d636cf72f64342c5d13040fcdea1))
* **encrypt:** refuse a path dotenvx would read as another file ([6e72910](https://github.com/jainal09/envdrift/commit/6e729105cd74d636cf72f64342c5d13040fcdea1))
* **git:** drop GIT_INTERNAL_SUPER_PREFIX with the other repository-local variables ([068fe84](https://github.com/jainal09/envdrift/commit/068fe84547f7f02d3c65a7d1847e067589605865))
* **guard:** run the committed-key `git rm --cached` in the key file's own folder ([7e3a3de](https://github.com/jainal09/envdrift/commit/7e3a3dee9aa98c527ed0bd34b73328b5b0f343aa))
* **keys:** read the file name literally in the printed untrack and checkout commands ([7e3a3de](https://github.com/jainal09/envdrift/commit/7e3a3dee9aa98c527ed0bd34b73328b5b0f343aa))
* **output:** keep a command inside a message on one line at any terminal width ([b547a73](https://github.com/jainal09/envdrift/commit/b547a7370b6d11b15d8f3caa658f9dfab87ac88c))
* **push:** report a skip-worktree mark git keeps when push runs in a commit's hook ([068fe84](https://github.com/jainal09/envdrift/commit/068fe84547f7f02d3c65a7d1847e067589605865))
* **sync:** find dotenvx for --check-decryption where the check runs it ([6e72910](https://github.com/jainal09/envdrift/commit/6e729105cd74d636cf72f64342c5d13040fcdea1))
* **sync:** make git ignore the keys file that sync and pull write ([7e3a3de](https://github.com/jainal09/envdrift/commit/7e3a3dee9aa98c527ed0bd34b73328b5b0f343aa))
* **validate:** check the default factories and defaults the app runs at startup ([2d558a7](https://github.com/jainal09/envdrift/commit/2d558a72843fcf3f28247067473328432b351376))
* **validate:** count an encrypted nested key that a model reads through an alias choice or path ([1cad917](https://github.com/jainal09/envdrift/commit/1cad917606b19a919755b82209198f91b5e66bb9))
* **validate:** do not count an unprefixed field name as an extra under env_prefix ([2d558a7](https://github.com/jainal09/envdrift/commit/2d558a72843fcf3f28247067473328432b351376))
* **validate:** fail a file when building the model raises a non-validation error ([2d558a7](https://github.com/jainal09/envdrift/commit/2d558a72843fcf3f28247067473328432b351376))
* **validate:** judge an error at an input key two fields read on the value the model reads ([1cad917](https://github.com/jainal09/envdrift/commit/1cad917606b19a919755b82209198f91b5e66bb9))
* **validate:** name a default_factory default instead of showing PydanticUndefined ([2d558a7](https://github.com/jainal09/envdrift/commit/2d558a72843fcf3f28247067473328432b351376))
* **validate:** read a multi-part AliasPath field as pydantic-settings decodes and merges it ([1cad917](https://github.com/jainal09/envdrift/commit/1cad917606b19a919755b82209198f91b5e66bb9))

## [11.1.12](https://github.com/jainal09/envdrift/compare/v11.1.11...v11.1.12) (2026-12-02)


### Bug Fixes

* **diff:** compare env_parse_none_str values as None on bool | None fields ([309c74f](https://github.com/jainal09/envdrift/commit/309c74fd2a02c74bba36eecf95539382540afd3d))
* **diff:** compare raw dotenv fallbacks as the text the app receives ([309c74f](https://github.com/jainal09/envdrift/commit/309c74fd2a02c74bba36eecf95539382540afd3d))
* **encrypt:** ignore continuation lines after a colon in checks and key rewrites ([309c74f](https://github.com/jainal09/envdrift/commit/309c74fd2a02c74bba36eecf95539382540afd3d))
* **encrypt:** name sops in the KEY: value warning under --backend sops ([309c74f](https://github.com/jainal09/envdrift/commit/309c74fd2a02c74bba36eecf95539382540afd3d))
* **lock:** keep --check --sync-keys read-only ([309c74f](https://github.com/jainal09/envdrift/commit/309c74fd2a02c74bba36eecf95539382540afd3d))
* **lock:** verify ciphertext values decrypt under the held key ([309c74f](https://github.com/jainal09/envdrift/commit/309c74fd2a02c74bba36eecf95539382540afd3d))
* **schema:** honor env_prefix_target in validate, diff, and encrypt --check ([309c74f](https://github.com/jainal09/envdrift/commit/309c74fd2a02c74bba36eecf95539382540afd3d))
* **validate:** apply no env prefix when env_prefix_target is None ([309c74f](https://github.com/jainal09/envdrift/commit/309c74fd2a02c74bba36eecf95539382540afd3d))
* **validate:** count encrypted nested keys toward a mapping's length limits ([309c74f](https://github.com/jainal09/envdrift/commit/309c74fd2a02c74bba36eecf95539382540afd3d))
* **validate:** fail closed on type() and typing.Union checks of stand-ins ([309c74f](https://github.com/jainal09/envdrift/commit/309c74fd2a02c74bba36eecf95539382540afd3d))
* **validate:** fail closed when a settings class's own __init__ cannot take the file alone ([309c74f](https://github.com/jainal09/envdrift/commit/309c74fd2a02c74bba36eecf95539382540afd3d))
* **validate:** fail encrypted nested keys a strict nested model does not declare ([309c74f](https://github.com/jainal09/envdrift/commit/309c74fd2a02c74bba36eecf95539382540afd3d))
* **validate:** judge the file alone, independent of hash seed and process environment ([309c74f](https://github.com/jainal09/envdrift/commit/309c74fd2a02c74bba36eecf95539382540afd3d))
* **validate:** keep checking a model when extra checks are off ([309c74f](https://github.com/jainal09/envdrift/commit/309c74fd2a02c74bba36eecf95539382540afd3d))
* **validate:** match pydantic-settings env-source decoding, nesting, and aliases ([309c74f](https://github.com/jainal09/envdrift/commit/309c74fd2a02c74bba36eecf95539382540afd3d))
* **validate:** pass a union of models whose one member fails only on ciphertext ([309c74f](https://github.com/jainal09/envdrift/commit/309c74fd2a02c74bba36eecf95539382540afd3d))
* **validate:** preserve NoDecode and ForceDecode on generic PEP 695 aliases ([309c74f](https://github.com/jainal09/envdrift/commit/309c74fd2a02c74bba36eecf95539382540afd3d))
* **validate:** read nested inputs, repeated keys and shared input keys like the app ([309c74f](https://github.com/jainal09/envdrift/commit/309c74fd2a02c74bba36eecf95539382540afd3d))

## [11.1.11](https://github.com/jainal09/envdrift/compare/v11.1.10...v11.1.11) (2026-12-01)


### Bug Fixes

* **config:** refuse a boolean setting that is not a TOML boolean ([38169eb](https://github.com/jainal09/envdrift/commit/38169eb85596e14ae356d5d24db6c123a1728a12))
* **config:** refuse a non-string git_hook_check.method at config load ([f5bb3d3](https://github.com/jainal09/envdrift/commit/f5bb3d371df6000dc816251900d9aa5d54484eb9))
* **decrypt:** fail --verify-vault for a file with no encrypted value ([b7d93c8](https://github.com/jainal09/envdrift/commit/b7d93c8323fc48084b72db29956d5294101fcccd))
* **encrypt:** fail closed when git would stage the .env.keys it wrote ([38169eb](https://github.com/jainal09/envdrift/commit/38169eb85596e14ae356d5d24db6c123a1728a12))
* **encrypt:** find a sensitive field by the name that binds it, and fail on a bad schema ([9ed6ddd](https://github.com/jainal09/envdrift/commit/9ed6ddd0f2967afc85d7e595c16c3e940bf1ef67))
* **encrypt:** keep a symlinked .env.keys out of git, the link as well as its target ([38169eb](https://github.com/jainal09/envdrift/commit/38169eb85596e14ae356d5d24db6c123a1728a12))
* **encrypt:** leave SOPS's key-group metadata out of the plaintext count ([f3b620f](https://github.com/jainal09/envdrift/commit/f3b620f13c5ee0a194643e5d0464cc9ba9a1dfa0))
* **encrypt:** refuse values dotenvx leaves plaintext, name them, and check KEY: value lines ([b7d93c8](https://github.com/jainal09/envdrift/commit/b7d93c8323fc48084b72db29956d5294101fcccd))
* **encrypt:** treat a bare PASSWORD, SECRET or TOKEN, and a PIN, as sensitive ([9ed6ddd](https://github.com/jainal09/envdrift/commit/9ed6ddd0f2967afc85d7e595c16c3e940bf1ef67))
* **encrypt:** write a symlinked env file's target instead of the link ([38169eb](https://github.com/jainal09/envdrift/commit/38169eb85596e14ae356d5d24db6c123a1728a12))
* **git:** extend a .gitignore that is not UTF-8 instead of crashing ([38169eb](https://github.com/jainal09/envdrift/commit/38169eb85596e14ae356d5d24db6c123a1728a12))
* **guard:** judge each finding by the line its own scanner counts ([f3b620f](https://github.com/jainal09/envdrift/commit/f3b620f13c5ee0a194643e5d0464cc9ba9a1dfa0))
* **guard:** leave SOPS's own metadata out of the entropy check ([f3b620f](https://github.com/jainal09/envdrift/commit/f3b620f13c5ee0a194643e5d0464cc9ba9a1dfa0))
* **guard:** put a trivy finding in the file guard handed trivy ([f3b620f](https://github.com/jainal09/envdrift/commit/f3b620f13c5ee0a194643e5d0464cc9ba9a1dfa0))
* **guard:** untrack the file a symlinked .env.keys leads to, not the link ([9ed6ddd](https://github.com/jainal09/envdrift/commit/9ed6ddd0f2967afc85d7e595c16c3e940bf1ef67))
* **hooks:** count a direct git hook as set up only when its envdrift block is whole ([38169eb](https://github.com/jainal09/envdrift/commit/38169eb85596e14ae356d5d24db6c123a1728a12))
* **hooks:** put the direct git hook checks where they run ([38169eb](https://github.com/jainal09/envdrift/commit/38169eb85596e14ae356d5d24db6c123a1728a12))
* **init:** accept valid Python class names that only fields must avoid ([f5bb3d3](https://github.com/jainal09/envdrift/commit/f5bb3d371df6000dc816251900d9aa5d54484eb9))
* **init:** alias a key named Field, int, bool or str, which the module evaluates ([b7d93c8](https://github.com/jainal09/envdrift/commit/b7d93c8323fc48084b72db29956d5294101fcccd))
* **init:** check generated field names in the NFKC form Python binds ([b7d93c8](https://github.com/jainal09/envdrift/commit/b7d93c8323fc48084b72db29956d5294101fcccd))
* **init:** escape the .env path in the docstring and refuse a module that does not compile ([b7d93c8](https://github.com/jainal09/envdrift/commit/b7d93c8323fc48084b72db29956d5294101fcccd))
* **init:** infer str for a digit string too long for an int field ([b7d93c8](https://github.com/jainal09/envdrift/commit/b7d93c8323fc48084b72db29956d5294101fcccd))
* **init:** print the key names and paths it reports as written ([9ed6ddd](https://github.com/jainal09/envdrift/commit/9ed6ddd0f2967afc85d7e595c16c3e940bf1ef67))
* **init:** replace each character no identifier may hold in a generated field name ([b7d93c8](https://github.com/jainal09/envdrift/commit/b7d93c8323fc48084b72db29956d5294101fcccd))
* **init:** write and print a fullwidth class name as Python binds it ([b7d93c8](https://github.com/jainal09/envdrift/commit/b7d93c8323fc48084b72db29956d5294101fcccd))
* **lock:** check an ephemeral mapping's encrypted file against the vault key ([38169eb](https://github.com/jainal09/envdrift/commit/38169eb85596e14ae356d5d24db6c123a1728a12))
* **lock:** encrypt an ephemeral mapping with the vault key it fetched ([38169eb](https://github.com/jainal09/envdrift/commit/38169eb85596e14ae356d5d24db6c123a1728a12))
* **lock:** make git ignore the keys file lock writes or uses ([38169eb](https://github.com/jainal09/envdrift/commit/38169eb85596e14ae356d5d24db6c123a1728a12))
* **lock:** name a plain .env mapping's key for its environment ([b7d93c8](https://github.com/jainal09/envdrift/commit/b7d93c8323fc48084b72db29956d5294101fcccd))
* **lock:** name the files a declined prompt leaves in plaintext ([38169eb](https://github.com/jainal09/envdrift/commit/38169eb85596e14ae356d5d24db6c123a1728a12))
* **lock:** put back a custom env_file's header when lock does not finish it ([38169eb](https://github.com/jainal09/envdrift/commit/38169eb85596e14ae356d5d24db6c123a1728a12))
* **lock:** stop when the vault key update is declined ([38169eb](https://github.com/jainal09/envdrift/commit/38169eb85596e14ae356d5d24db6c123a1728a12))
* **lock:** write a re-labeled key to the file a symlinked keys file points to ([38169eb](https://github.com/jainal09/envdrift/commit/38169eb85596e14ae356d5d24db6c123a1728a12))
* **output:** print a path that holds a byte that is not UTF-8 instead of crashing ([9ed6ddd](https://github.com/jainal09/envdrift/commit/9ed6ddd0f2967afc85d7e595c16c3e940bf1ef67))
* **output:** print each suggested command on one line, whatever the terminal's width ([9ed6ddd](https://github.com/jainal09/envdrift/commit/9ed6ddd0f2967afc85d7e595c16c3e940bf1ef67))
* **output:** quote the paths in the commands envdrift suggests ([9ed6ddd](https://github.com/jainal09/envdrift/commit/9ed6ddd0f2967afc85d7e595c16c3e940bf1ef67))
* **output:** warn when a printed Windows command holds a name the shell still expands ([9ed6ddd](https://github.com/jainal09/envdrift/commit/9ed6ddd0f2967afc85d7e595c16c3e940bf1ef67))
* **partial:** check that git ignores each combined file it gitignores ([38169eb](https://github.com/jainal09/envdrift/commit/38169eb85596e14ae356d5d24db6c123a1728a12))
* **partial:** gitignore and check symlinked keys and combined files ([f5bb3d3](https://github.com/jainal09/envdrift/commit/f5bb3d371df6000dc816251900d9aa5d54484eb9))
* **partial:** stop calling a mark made in a commit's own index applied ([38169eb](https://github.com/jainal09/envdrift/commit/38169eb85596e14ae356d5d24db6c123a1728a12))
* **sync:** fail --ci when a stale key was not updated or a schema check failed ([b7d93c8](https://github.com/jainal09/envdrift/commit/b7d93c8323fc48084b72db29956d5294101fcccd))
* **sync:** fail a decryption check that could not run dotenvx ([9ed6ddd](https://github.com/jainal09/envdrift/commit/9ed6ddd0f2967afc85d7e595c16c3e940bf1ef67))
* **sync:** make lock --check and sync --verify set up no git hooks ([38169eb](https://github.com/jainal09/envdrift/commit/38169eb85596e14ae356d5d24db6c123a1728a12))
* **sync:** never evaluate a value in the --check-decryption check ([b7d93c8](https://github.com/jainal09/envdrift/commit/b7d93c8323fc48084b72db29956d5294101fcccd))
* **sync:** never report "Schema: valid" when --validate-schema validated nothing ([b7d93c8](https://github.com/jainal09/envdrift/commit/b7d93c8323fc48084b72db29956d5294101fcccd))
* **sync:** pass --check-decryption only when a real ciphertext was decrypted ([b7d93c8](https://github.com/jainal09/envdrift/commit/b7d93c8323fc48084b72db29956d5294101fcccd))
* **sync:** refuse --schema without --validate-schema ([9ed6ddd](https://github.com/jainal09/envdrift/commit/9ed6ddd0f2967afc85d7e595c16c3e940bf1ef67))
* **sync:** say why a mapping was skipped ([9ed6ddd](https://github.com/jainal09/envdrift/commit/9ed6ddd0f2967afc85d7e595c16c3e940bf1ef67))
* **sync:** test ephemeral mappings in --check-decryption with the vault key ([b7d93c8](https://github.com/jainal09/envdrift/commit/b7d93c8323fc48084b72db29956d5294101fcccd))
* **sync:** write EnvKeysFile keys through a symlink to its target ([f5bb3d3](https://github.com/jainal09/envdrift/commit/f5bb3d371df6000dc816251900d9aa5d54484eb9))
* **validate:** fail an encrypted field whose own validator can read other fields ([9ed6ddd](https://github.com/jainal09/envdrift/commit/9ed6ddd0f2967afc85d7e595c16c3e940bf1ef67))
* **validate:** never judge an encrypted value by its default in a model check ([9ed6ddd](https://github.com/jainal09/envdrift/commit/9ed6ddd0f2967afc85d7e595c16c3e940bf1ef67))
* **validate:** never write a --fix template key that only a JSON value binds ([9ed6ddd](https://github.com/jainal09/envdrift/commit/9ed6ddd0f2967afc85d7e595c16c3e940bf1ef67))
* **validate:** print the --fix template whole, and keep every line of a default a comment ([9ed6ddd](https://github.com/jainal09/envdrift/commit/9ed6ddd0f2967afc85d7e595c16c3e940bf1ef67))
* **validate:** quote a --fix template key that python-dotenv reads only in quotes ([9ed6ddd](https://github.com/jainal09/envdrift/commit/9ed6ddd0f2967afc85d7e595c16c3e940bf1ef67))
* **validate:** run the model's checks when a required value is encrypted ([9ed6ddd](https://github.com/jainal09/envdrift/commit/9ed6ddd0f2967afc85d7e595c16c3e940bf1ef67))

## [11.1.10](https://github.com/jainal09/envdrift/compare/v11.1.9...v11.1.10) (2026-11-17)


### Bug Fixes

* **encrypt:** keep every value intact and never call plaintext encrypted ([#1056](https://github.com/jainal09/envdrift/issues/1056)) ([e07baae](https://github.com/jainal09/envdrift/commit/e07baae45a32b5f6e36ffb59cf85c395e6facff2))
* **guard:** end a timed-out tool's outlived child on macOS and Windows ([#1053](https://github.com/jainal09/envdrift/issues/1053)) ([b9ec498](https://github.com/jainal09/envdrift/commit/b9ec498ddc006a4f8bbe5a0a010cca8563fb0a16))

## [11.1.9](https://github.com/jainal09/envdrift/compare/v11.1.8...v11.1.9) (2026-11-17)


### Bug Fixes

* **guard:** keep found secrets local and never miss a committed one ([#1046](https://github.com/jainal09/envdrift/issues/1046)) ([a0e9f07](https://github.com/jainal09/envdrift/commit/a0e9f071de78ff461ec918d01ae43f48132e9552))

## [11.1.8](https://github.com/jainal09/envdrift/compare/v11.1.7...v11.1.8) (2026-11-16)


### Bug Fixes

* **decrypt:** reject directories before backend and vault setup ([#1002](https://github.com/jainal09/envdrift/issues/1002)) ([39eefd6](https://github.com/jainal09/envdrift/commit/39eefd6eac67e03c32552f60d61f678f74c4d8ed)), closes [#960](https://github.com/jainal09/envdrift/issues/960)
* **hooks:** preserve existing hooks without a final newline ([#1003](https://github.com/jainal09/envdrift/issues/1003)) ([a89f2b3](https://github.com/jainal09/envdrift/commit/a89f2b38df31942e722d6ea2e6f1c43ba0bebcaa))
* **init:** omit sensitive defaults and preserve leading zeros ([#1005](https://github.com/jainal09/envdrift/issues/1005)) ([587d845](https://github.com/jainal09/envdrift/commit/587d845dc9d8ceec771d2bee5c8138065247aeac))
* **keys:** encrypt with the dotenvx key a folder already holds, and fail closed when it cannot ([#1018](https://github.com/jainal09/envdrift/issues/1018)) ([cea2650](https://github.com/jainal09/envdrift/commit/cea265075ef554958df9202142be1fa0b4870e3b))
* **output:** print paths, names and errors literally instead of as Rich markup ([#1021](https://github.com/jainal09/envdrift/issues/1021)) ([cdc5836](https://github.com/jainal09/envdrift/commit/cdc5836d481131280c14f493df4fe3240b06c016))
* **partial:** restore partly decrypted files and name the secrets git cannot protect ([#1025](https://github.com/jainal09/envdrift/issues/1025)) ([06ba435](https://github.com/jainal09/envdrift/commit/06ba4359caffd29140ddffc7970616b392e0f629)), closes [#948](https://github.com/jainal09/envdrift/issues/948) [#961](https://github.com/jainal09/envdrift/issues/961) [#962](https://github.com/jainal09/envdrift/issues/962) [#963](https://github.com/jainal09/envdrift/issues/963) [#998](https://github.com/jainal09/envdrift/issues/998) [#999](https://github.com/jainal09/envdrift/issues/999)
* **sync:** validate non-identifier dotenv aliases ([#1001](https://github.com/jainal09/envdrift/issues/1001)) ([af05a8c](https://github.com/jainal09/envdrift/commit/af05a8cab41fab989b6f48b4db2a54c0a382e637)), closes [#965](https://github.com/jainal09/envdrift/issues/965)
* **validate:** enforce model-level string length limits ([#1013](https://github.com/jainal09/envdrift/issues/1013)) ([6685307](https://github.com/jainal09/envdrift/commit/66853071b2eb1fb72f8cae13b65bcdab71721f66)), closes [#952](https://github.com/jainal09/envdrift/issues/952)
* **validate:** render diagnostic values as literal text ([#1012](https://github.com/jainal09/envdrift/issues/1012)) ([ad084ce](https://github.com/jainal09/envdrift/commit/ad084ceb98a110d41b8afad0ea9277e8517a6d28))

## [11.1.7](https://github.com/jainal09/envdrift/compare/v11.1.6...v11.1.7) (2026-11-14)


### Bug Fixes

* **kingfisher:** bring the tests and docs up to Kingfisher 2.x ([#930](https://github.com/jainal09/envdrift/issues/930)) ([b6f6a3d](https://github.com/jainal09/envdrift/commit/b6f6a3d5d76d59993eaef59163a48b8b853cb4b1))
* **scanner:** report files too big to scan, find every sha512crypt form, count lines as git does ([#936](https://github.com/jainal09/envdrift/issues/936)) ([5c8e75a](https://github.com/jainal09/envdrift/commit/5c8e75a401af34bc500ecb07a881c859c9b07bfb))

## [11.1.6](https://github.com/jainal09/envdrift/compare/v11.1.5...v11.1.6) (2026-10-29)


### Bug Fixes

* **git:** keep a git hook's variables only for a file of the hook's repository ([#927](https://github.com/jainal09/envdrift/issues/927)) ([ea22784](https://github.com/jainal09/envdrift/commit/ea22784d080be9e517c7d526f412b4d05208d531))
* **scanner:** kill a timed-out tool's process tree and find git-secrets' install off PATH ([#921](https://github.com/jainal09/envdrift/issues/921)) ([0598dca](https://github.com/jainal09/envdrift/commit/0598dcae1bd0444c78746f72e44d6d03e18c0253))
* **scanner:** kill the processes that still hold a timed-out tool's output ([#929](https://github.com/jainal09/envdrift/issues/929)) ([2b19471](https://github.com/jainal09/envdrift/commit/2b19471d5e0e17c04e45270073798be2d726269b))

## [11.1.5](https://github.com/jainal09/envdrift/compare/v11.1.4...v11.1.5) (2026-10-29)


### Bug Fixes

* **scanner:** fail the native scan when git cannot list a directory's files ([#914](https://github.com/jainal09/envdrift/issues/914)) ([6a55ee8](https://github.com/jainal09/envdrift/commit/6a55ee83820b1edc62c09958ec4d3aec18d2e1f8))
* **scanner:** run every scanner without the git variables a hook exported ([#918](https://github.com/jainal09/envdrift/issues/918)) ([ec4be7f](https://github.com/jainal09/envdrift/commit/ec4be7f646a6d4d36a84a8728f078f5cd04aa57c))

## [11.1.4](https://github.com/jainal09/envdrift/compare/v11.1.3...v11.1.4) (2026-10-28)


### Bug Fixes

* **scanner:** kill a timed-out scanner's tool instead of leaving it running ([#909](https://github.com/jainal09/envdrift/issues/909)) ([db292b9](https://github.com/jainal09/envdrift/commit/db292b9fe5c4563c8376a9259c53740dd1eff85f))
* **scanner:** run the real git-secrets and trufflehog in CI and fix what they exposed ([#913](https://github.com/jainal09/envdrift/issues/913)) ([4984545](https://github.com/jainal09/envdrift/commit/498454588d8ffcc00efae76920d9ecea5276a16e))

## [11.1.3](https://github.com/jainal09/envdrift/compare/v11.1.2...v11.1.3) (2026-10-28)


### Bug Fixes

* **scanner:** fail the scan when a scanner writes a report envdrift cannot parse ([#874](https://github.com/jainal09/envdrift/issues/874)) ([84146fc](https://github.com/jainal09/envdrift/commit/84146fca9d8d15e0f45230f2d82ff47b27311f94))
* **scanner:** fail the scan when git-secrets cannot run, instead of passing it as clean ([#872](https://github.com/jainal09/envdrift/issues/872)) ([84146fc](https://github.com/jainal09/envdrift/commit/84146fca9d8d15e0f45230f2d82ff47b27311f94))
* **scanner:** keep the reports of trufflehog and detect-secrets out of their error messages ([84146fc](https://github.com/jainal09/envdrift/commit/84146fca9d8d15e0f45230f2d82ff47b27311f94))
* **scanner:** name every scanner exception and fail the scan instead of passing it as clean ([#872](https://github.com/jainal09/envdrift/issues/872)) ([84146fc](https://github.com/jainal09/envdrift/commit/84146fca9d8d15e0f45230f2d82ff47b27311f94))
* **scanner:** read scanner JSON reports as UTF-8 on every platform ([#873](https://github.com/jainal09/envdrift/issues/873)) ([84146fc](https://github.com/jainal09/envdrift/commit/84146fca9d8d15e0f45230f2d82ff47b27311f94))
* **scanner:** stop waiting for a scanner past its time limit, so guard can no longer hang ([#870](https://github.com/jainal09/envdrift/issues/870)) ([84146fc](https://github.com/jainal09/envdrift/commit/84146fca9d8d15e0f45230f2d82ff47b27311f94))

## [11.1.2](https://github.com/jainal09/envdrift/compare/v11.1.1...v11.1.2) (2026-10-28)


### Bug Fixes

* **scanner:** do not hang the native scan on a named pipe in a directory outside git ([#863](https://github.com/jainal09/envdrift/issues/863)) ([5d8a359](https://github.com/jainal09/envdrift/commit/5d8a35994f3a1e029b901f81c268ba98f994b07f))
* **scanner:** let a bare ignore_paths or ignore_rules name hide a directory from all scanners ([#865](https://github.com/jainal09/envdrift/issues/865)) ([5d8a359](https://github.com/jainal09/envdrift/commit/5d8a35994f3a1e029b901f81c268ba98f994b07f))
* **scanner:** report a file once per scanner when two scan paths reach it by different names ([#861](https://github.com/jainal09/envdrift/issues/861)) ([5d8a359](https://github.com/jainal09/envdrift/commit/5d8a35994f3a1e029b901f81c268ba98f994b07f))

## [11.1.1](https://github.com/jainal09/envdrift/compare/v11.1.0...v11.1.1) (2026-10-14)


### Bug Fixes

* **scanner:** do not fail the native scan on a symlink loop on Python 3.11 and 3.12 ([eea3e6a](https://github.com/jainal09/envdrift/commit/eea3e6a0b71ca470aa94514f3fb3f5e35e077925))
* **scanner:** let an ignore_rules pattern with a character class match a trailing part of a path ([eea3e6a](https://github.com/jainal09/envdrift/commit/eea3e6a0b71ca470aa94514f3fb3f5e35e077925))
* **scanner:** match an absolute ignore pattern against a file's absolute path whatever a scanner reported ([eea3e6a](https://github.com/jainal09/envdrift/commit/eea3e6a0b71ca470aa94514f3fb3f5e35e077925))
* **scanner:** match relative ignore globs only below the directory guard runs in ([#859](https://github.com/jainal09/envdrift/issues/859)) ([eea3e6a](https://github.com/jainal09/envdrift/commit/eea3e6a0b71ca470aa94514f3fb3f5e35e077925))

## [11.1.0](https://github.com/jainal09/envdrift/compare/v11.0.9...v11.1.0) (2026-10-14)


### Features

* **scanner:** warn when the installed detect-secrets is not the pinned version ([3294d23](https://github.com/jainal09/envdrift/commit/3294d23b875689c4b7c1fe80aa896aa2b08ebe2e))


### Bug Fixes

* **scanner:** grade every scanner's findings by one severity policy ([#850](https://github.com/jainal09/envdrift/issues/850)) ([3294d23](https://github.com/jainal09/envdrift/commit/3294d23b875689c4b7c1fe80aa896aa2b08ebe2e))
* **scanner:** scan directories outside git and below a repository's top level in detect-secrets ([#851](https://github.com/jainal09/envdrift/issues/851)) ([3294d23](https://github.com/jainal09/envdrift/commit/3294d23b875689c4b7c1fe80aa896aa2b08ebe2e))
* **scanner:** scan git-tracked files with non-ASCII names in detect-secrets ([3294d23](https://github.com/jainal09/envdrift/commit/3294d23b875689c4b7c1fe80aa896aa2b08ebe2e))

## [11.0.9](https://github.com/jainal09/envdrift/compare/v11.0.8...v11.0.9) (2026-10-14)


### Bug Fixes

* **scanner:** apply a repo-root .gitleaksignore to nested --pr-base files ([#854](https://github.com/jainal09/envdrift/issues/854)) ([734141c](https://github.com/jainal09/envdrift/commit/734141c24db6c2009ef74bb90b25c87dab119b4d))
* **scanner:** pass -- before the path so a dash-named file cannot change gitleaks flags ([734141c](https://github.com/jainal09/envdrift/commit/734141c24db6c2009ef74bb90b25c87dab119b4d))
* **scanner:** scan symlinked directories given by absolute path ([#853](https://github.com/jainal09/envdrift/issues/853)) ([734141c](https://github.com/jainal09/envdrift/commit/734141c24db6c2009ef74bb90b25c87dab119b4d))
* **scanner:** show one path form per file across all scanners ([#855](https://github.com/jainal09/envdrift/issues/855)) ([734141c](https://github.com/jainal09/envdrift/commit/734141c24db6c2009ef74bb90b25c87dab119b4d))

## [11.0.8](https://github.com/jainal09/envdrift/compare/v11.0.7...v11.0.8) (2026-10-13)


### Bug Fixes

* **scanner:** grade Infisical rule IDs by what the CLI actually emits ([#844](https://github.com/jainal09/envdrift/issues/844)) ([d3e5c02](https://github.com/jainal09/envdrift/commit/d3e5c028c26096829438c04dbd819c58a9979868))
* **scanner:** Infisical history scans run on the repository root and fail closed ([#852](https://github.com/jainal09/envdrift/issues/852)) ([d3e5c02](https://github.com/jainal09/envdrift/commit/d3e5c028c26096829438c04dbd819c58a9979868))
* **scanner:** key detect-secrets severities on the type names it emits ([d3e5c02](https://github.com/jainal09/envdrift/commit/d3e5c028c26096829438c04dbd819c58a9979868))
* **scanner:** resolve relative scan paths for gitleaks and Infisical ([#843](https://github.com/jainal09/envdrift/issues/843)) ([d3e5c02](https://github.com/jainal09/envdrift/commit/d3e5c028c26096829438c04dbd819c58a9979868))
* **scanner:** strip ANSI from every scanner error and count each file once ([d3e5c02](https://github.com/jainal09/envdrift/commit/d3e5c028c26096829438c04dbd819c58a9979868))


### Documentation

* **agents:** release PRs need a manual merge; GITHUB_TOKEN merges skip push CI ([d3e5c02](https://github.com/jainal09/envdrift/commit/d3e5c028c26096829438c04dbd819c58a9979868))

## [11.0.7](https://github.com/jainal09/envdrift/compare/v11.0.6...v11.0.7) (2026-10-11)


### Bug Fixes

* **scanner:** pass --confidence low to Infisical and report nested secret components ([#834](https://github.com/jainal09/envdrift/issues/834)) ([76b1d83](https://github.com/jainal09/envdrift/commit/76b1d839f211ea62bdf14e24b8e33f83fb6a4d5c))
* **validate:** make the BOM warning conditional on the app's python-dotenv ([#817](https://github.com/jainal09/envdrift/issues/817)) ([76b1d83](https://github.com/jainal09/envdrift/commit/76b1d839f211ea62bdf14e24b8e33f83fb6a4d5c))

## [11.0.6](https://github.com/jainal09/envdrift/compare/v11.0.5...v11.0.6) (2026-10-03)


### Bug Fixes

* unblock dependency PRs (python-dotenv 1.2.4 parsing, agent Go 1.26.6 floor) ([#818](https://github.com/jainal09/envdrift/issues/818)) ([04c5b5c](https://github.com/jainal09/envdrift/commit/04c5b5c653ec0d44af4877e2e239454aaee6c8c0))

## [11.0.5](https://github.com/jainal09/envdrift/compare/v11.0.4...v11.0.5) (2026-09-10)


### Documentation

* credit the AI review bots' open-source programs ([#772](https://github.com/jainal09/envdrift/issues/772)) ([c9e5f0c](https://github.com/jainal09/envdrift/commit/c9e5f0c68e0b23b08f6808801975a9a923fe8c36))

## [11.0.4](https://github.com/jainal09/envdrift/compare/v11.0.3...v11.0.4) (2026-08-03)


### Bug Fixes

* **renovate:** gate indirect Go majors behind dashboard approval ([#727](https://github.com/jainal09/envdrift/issues/727)) ([681cf7e](https://github.com/jainal09/envdrift/commit/681cf7e797e1580e6caff9f92a13b787840ea80f))

## [11.0.3](https://github.com/jainal09/envdrift/compare/v11.0.2...v11.0.3) (2026-08-03)


### Bug Fixes

* **renovate:** track Go indirect deps, pin CI tooling, close audit gaps ([#720](https://github.com/jainal09/envdrift/issues/720)) ([d6e2680](https://github.com/jainal09/envdrift/commit/d6e2680ff0cb6b92c484245cb50d431acd861b9a))

## [11.0.2](https://github.com/jainal09/envdrift/compare/v11.0.1...v11.0.2) (2026-08-03)


### Bug Fixes

* **deps:** bring every pin to latest and repair the Renovate tracking that let them freeze ([#716](https://github.com/jainal09/envdrift/issues/716)) ([32111eb](https://github.com/jainal09/envdrift/commit/32111eb4e4d24178ca1ecab481667299de9adf63))

## [11.0.1](https://github.com/jainal09/envdrift/compare/v11.0.0...v11.0.1) (2026-08-02)


### Bug Fixes

* **deps:** patch 25 Python dependency security advisories ([#710](https://github.com/jainal09/envdrift/issues/710)) ([0fad8ae](https://github.com/jainal09/envdrift/commit/0fad8ae79298ae52664ddb31bfe2ea7875c7e384))

## [11.0.0](https://github.com/jainal09/envdrift/compare/v10.17.4...v11.0.0) (2026-07-14)


### Features

* declare envdrift stable ([#688](https://github.com/jainal09/envdrift/issues/688)) ([4f1cbaf](https://github.com/jainal09/envdrift/commit/4f1cbaf751a626ea6d6dffb89a79cdb29ee67f8c))


### Documentation

* record the Release-As squash-body gotcha ([#690](https://github.com/jainal09/envdrift/issues/690)) ([6956e84](https://github.com/jainal09/envdrift/commit/6956e84e11bc5ac33b041137fafbd16bb0435804))

## [10.17.4](https://github.com/jainal09/envdrift/compare/v10.17.3...v10.17.4) (2026-07-14)


### Bug Fixes

* **output:** route human diagnostics to stderr ([#677](https://github.com/jainal09/envdrift/issues/677)) ([c933f32](https://github.com/jainal09/envdrift/commit/c933f32df2ec48d56515eda82782a7d491d1e064))

## [10.17.3](https://github.com/jainal09/envdrift/compare/v10.17.2...v10.17.3) (2026-07-14)


### Bug Fixes

* **lock:** verify skipped vault secrets before encryption ([#670](https://github.com/jainal09/envdrift/issues/670)) ([910a912](https://github.com/jainal09/envdrift/commit/910a912b7879bf7fa71de5479331d3ef1594bc52))
* **schema:** honor pydantic settings env prefixes ([#672](https://github.com/jainal09/envdrift/issues/672)) ([0c03542](https://github.com/jainal09/envdrift/commit/0c03542db134240ee9f1cc6166c65474486adbe2))
* **validator:** surface model errors and honor sensitive aliases ([#667](https://github.com/jainal09/envdrift/issues/667)) ([1db44c5](https://github.com/jainal09/envdrift/commit/1db44c5742b1bb654dbab41c14477c895f77029d))

## [10.17.2](https://github.com/jainal09/envdrift/compare/v10.17.1...v10.17.2) (2026-07-14)


### Bug Fixes

* **sync:** verify exits 1 on errors and flags missing vault secrets ([#661](https://github.com/jainal09/envdrift/issues/661)) ([1150ec6](https://github.com/jainal09/envdrift/commit/1150ec6936d15ec6c4f0b23e9e7683467086a9cd))

## [10.17.1](https://github.com/jainal09/envdrift/compare/v10.17.0...v10.17.1) (2026-07-13)


### Bug Fixes

* **decrypt:** share vault setting resolution for verification ([#662](https://github.com/jainal09/envdrift/issues/662)) ([f7e480e](https://github.com/jainal09/envdrift/commit/f7e480e48ec38b3d5714f5f81f6b83d48bd3c849))

## [10.17.0](https://github.com/jainal09/envdrift/compare/v10.16.16...v10.17.0) (2026-07-13)


### Features

* **cli:** add profile filters and drift exit gate ([#647](https://github.com/jainal09/envdrift/issues/647)) ([aa89dd6](https://github.com/jainal09/envdrift/commit/aa89dd61abede84e72e1e98e8f89f9346e93801c))


### Bug Fixes

* **install:** detect non-functional agent binary in install check and agent status ([#644](https://github.com/jainal09/envdrift/issues/644)) ([ef95f15](https://github.com/jainal09/envdrift/commit/ef95f15abe08eb7e9a3b68483b29b0e3bcb65f38))
* **parser:** warn when env lines cannot be parsed ([#648](https://github.com/jainal09/envdrift/issues/648)) ([39e289f](https://github.com/jainal09/envdrift/commit/39e289f2dc989c127f05be543bbcfc2eac64aaf5))
* **vault:** infer provider, truthful error labels, VAULT_ADDR fallback ([#652](https://github.com/jainal09/envdrift/issues/652)) ([8bd3ece](https://github.com/jainal09/envdrift/commit/8bd3ece8ecd26a242da43a143f35d73fa1027c06))

## [10.16.16](https://github.com/jainal09/envdrift/compare/v10.16.15...v10.16.16) (2026-07-13)


### Bug Fixes

* **encrypt:** exclude SOPS metadata from plaintext count in --check ([#643](https://github.com/jainal09/envdrift/issues/643)) ([22e1b6d](https://github.com/jainal09/envdrift/commit/22e1b6dafec6e344db11eb1e04600967aa33ee97))
* **partial:** point secrets-only tip to pull-partial ([#645](https://github.com/jainal09/envdrift/issues/645)) ([41db297](https://github.com/jainal09/envdrift/commit/41db29753ad44e140b668d9cb8237bc086bd9c78))

## [10.16.15](https://github.com/jainal09/envdrift/compare/v10.16.14...v10.16.15) (2026-07-12)


### Bug Fixes

* **scanner:** report incomplete scans truthfully ([#641](https://github.com/jainal09/envdrift/issues/641)) ([de834a7](https://github.com/jainal09/envdrift/commit/de834a7810fb459817c7a7ed96f897752744c49f))

## [10.16.14](https://github.com/jainal09/envdrift/compare/v10.16.13...v10.16.14) (2026-07-12)


### Bug Fixes

* **scanner:** scan untracked non-env files ([#639](https://github.com/jainal09/envdrift/issues/639)) ([0fe89aa](https://github.com/jainal09/envdrift/commit/0fe89aa17f5a584f419bbc8beb02e06bac47006e))

## [10.16.13](https://github.com/jainal09/envdrift/compare/v10.16.12...v10.16.13) (2026-07-11)


### Documentation

* align vault and monorepo config examples ([#624](https://github.com/jainal09/envdrift/issues/624)) ([a8d5c86](https://github.com/jainal09/envdrift/commit/a8d5c86b976878685072d85f6aec13ddbaaa5275))

## [10.16.12](https://github.com/jainal09/envdrift/compare/v10.16.11...v10.16.12) (2026-07-11)


### Bug Fixes

* **parser:** address key lexer review findings ([#622](https://github.com/jainal09/envdrift/issues/622)) ([0da0d53](https://github.com/jainal09/envdrift/commit/0da0d53eb00133b992e1ea3abf299dc7f5dd55f4))

## [10.16.11](https://github.com/jainal09/envdrift/compare/v10.16.10...v10.16.11) (2026-07-11)


### Bug Fixes

* **parser:** mirror quoted and bare key semantics ([#620](https://github.com/jainal09/envdrift/issues/620)) ([10ba096](https://github.com/jainal09/envdrift/commit/10ba096f5a8d9656162872a61b3738ad7aa7466c))

## [10.16.10](https://github.com/jainal09/envdrift/compare/v10.16.9...v10.16.10) (2026-07-11)


### Documentation

* correct encryption and guard examples ([#614](https://github.com/jainal09/envdrift/issues/614)) ([8e3ddd0](https://github.com/jainal09/envdrift/commit/8e3ddd0f431fe33a878234024b2fc3d619a31d99))

## [10.16.9](https://github.com/jainal09/envdrift/compare/v10.16.8...v10.16.9) (2026-07-11)


### Bug Fixes

* **install:** support Python launcher arguments ([#610](https://github.com/jainal09/envdrift/issues/610)) ([b731164](https://github.com/jainal09/envdrift/commit/b731164d96efa7eee708e8d9c45c77954dfd50db))

## [10.16.8](https://github.com/jainal09/envdrift/compare/v10.16.7...v10.16.8) (2026-07-11)


### Bug Fixes

* **scanner:** bound auto-install downloads ([#606](https://github.com/jainal09/envdrift/issues/606)) ([8a7e01b](https://github.com/jainal09/envdrift/commit/8a7e01be6650a8a5d88e57f38c4b7cfe6fdd860c))

## [10.16.7](https://github.com/jainal09/envdrift/compare/v10.16.6...v10.16.7) (2026-07-10)


### Bug Fixes

* **scanner:** discover non-ASCII Git paths ([#601](https://github.com/jainal09/envdrift/issues/601)) ([bd4a420](https://github.com/jainal09/envdrift/commit/bd4a420262893da3839f3ea5c6d699b28733b4ad))

## [10.16.6](https://github.com/jainal09/envdrift/compare/v10.16.5...v10.16.6) (2026-07-10)


### Bug Fixes

* **scanner:** avoid Git metadata false positives ([#597](https://github.com/jainal09/envdrift/issues/597)) ([3ee9d1a](https://github.com/jainal09/envdrift/commit/3ee9d1a6d82d81a374a1468dbabf1279c7c9cb23))


### Documentation

* **sync:** correct dotenvx v2 rotation guidance ([#599](https://github.com/jainal09/envdrift/issues/599)) ([059d3bf](https://github.com/jainal09/envdrift/commit/059d3bffbfa0e2fcb61c8bf78277d1ead4c19c0d))

## [10.16.5](https://github.com/jainal09/envdrift/compare/v10.16.4...v10.16.5) (2026-07-10)


### Bug Fixes

* **partial:** detect quoted ciphertext with comments ([#595](https://github.com/jainal09/envdrift/issues/595)) ([c945312](https://github.com/jainal09/envdrift/commit/c945312d5b8d2a230cbafb49fbe2d113c2c46f04))

## [10.16.4](https://github.com/jainal09/envdrift/compare/v10.16.3...v10.16.4) (2026-07-10)


### Bug Fixes

* **hook:** make encryption checks complete ([#591](https://github.com/jainal09/envdrift/issues/591)) ([b0cfd63](https://github.com/jainal09/envdrift/commit/b0cfd63e9dc67ae2a6ff1873b0a86fc3f2134a26))

## [10.16.3](https://github.com/jainal09/envdrift/compare/v10.16.2...v10.16.3) (2026-07-08)


### Documentation

* **agents:** reliability-first operating guide + autonomy tooling ([#589](https://github.com/jainal09/envdrift/issues/589)) ([175c341](https://github.com/jainal09/envdrift/commit/175c34176d911be62b69235e9a6d541d50ad60d8))

## [10.16.2](https://github.com/jainal09/envdrift/compare/v10.16.1...v10.16.2) (2026-07-07)


### Bug Fixes

* **agent:** make auto-encryption pipeline functional end-to-end ([#504](https://github.com/jainal09/envdrift/issues/504)) ([dc02fb5](https://github.com/jainal09/envdrift/commit/dc02fb54a22b2eac05bffd77758ca97cedf55f95))
* **agent:** wire global config, survive registry corruption, unwedge guardian, rotate logs ([#524](https://github.com/jainal09/envdrift/issues/524)) ([bf06709](https://github.com/jainal09/envdrift/commit/bf067096d0909771b74970f5c4a43b283f08c9a1))
* **ci:** stop dependency drift breaking every fresh CI run ([#558](https://github.com/jainal09/envdrift/issues/558)) ([803e22c](https://github.com/jainal09/envdrift/commit/803e22c7b4aaee0f82f918d4b5af3fe5a7e61067))
* **config:** error on malformed/unreadable config and warn on unknown keys ([#520](https://github.com/jainal09/envdrift/issues/520)) ([6445b3a](https://github.com/jainal09/envdrift/commit/6445b3a5a710f10d4e4236fed5d1263d4cbf405a))
* **encrypt:** refuse key-file targets and unsafe filenames; write standard key headers ([#509](https://github.com/jainal09/envdrift/issues/509)) ([c6b9f11](https://github.com/jainal09/envdrift/commit/c6b9f1106f96e1ac30f1ed16b13f20e380b78ec4))
* **guard:** fail on unresolvable --pr-base, scan staged blobs, honor --history ([#514](https://github.com/jainal09/envdrift/issues/514)) ([78d5c7c](https://github.com/jainal09/envdrift/commit/78d5c7c78994a7f67f76f606933f788a1d55c70f))
* **guard:** truthful exit codes and validated config across all output modes ([#526](https://github.com/jainal09/envdrift/issues/526)) ([c51e60c](https://github.com/jainal09/envdrift/commit/c51e60c2f9b5595604f51f067a8e4f47c548518a))
* **hook:** generate a passing hook, preserve YAML, fail cleanly on bad config ([#512](https://github.com/jainal09/envdrift/issues/512)) ([cb4344c](https://github.com/jainal09/envdrift/commit/cb4344cdd6ef150cbc42dc8930fa1743e1e50a1d))
* **install:** retry atomic-install rename on Windows PermissionError ([#587](https://github.com/jainal09/envdrift/issues/587)) ([2b0ed3c](https://github.com/jainal09/envdrift/commit/2b0ed3ca2d18f69218509431c502cb93cfc7d3a1))
* **install:** support Windows PowerShell 5.1 and non-ASCII install paths in cmd wrapper ([#483](https://github.com/jainal09/envdrift/issues/483)) ([#503](https://github.com/jainal09/envdrift/issues/503)) ([d72bd92](https://github.com/jainal09/envdrift/commit/d72bd92fe07edc12057e5ba32b216559c0a0cc03))
* **install:** verify download integrity strictly for scanners and agent ([#519](https://github.com/jainal09/envdrift/issues/519)) ([6f6b127](https://github.com/jainal09/envdrift/commit/6f6b1275fb66ff95ce01f81a412a77067e758c65))
* **packaging:** raise typer floor to the real minimum (0.15.4) ([#496](https://github.com/jainal09/envdrift/issues/496)) ([#508](https://github.com/jainal09/envdrift/issues/508)) ([9c7017f](https://github.com/jainal09/envdrift/commit/9c7017f9a10f28fb8c00f90732da6277cf46f8b6))
* **parser:** match python-dotenv on interpolation, comments, escapes, BOM, line splits ([#536](https://github.com/jainal09/envdrift/issues/536)) ([57aed39](https://github.com/jainal09/envdrift/commit/57aed39c8679a88fd4e1ee92530da4c9b9857c96))
* **parser:** parse quoted multiline values like python-dotenv ([#574](https://github.com/jainal09/envdrift/issues/574)) ([efe1ce4](https://github.com/jainal09/envdrift/commit/efe1ce483d85420982a038e92edda527b8b9e287))
* **push:** verify encryption before success and write merged files safely ([#510](https://github.com/jainal09/envdrift/issues/510)) ([02dd662](https://github.com/jainal09/envdrift/commit/02dd6629216857f11cfd8ce001f5997d2812aad5))
* **registry:** lock writes, preserve corrupt files, fail cleanly on bad JSON ([#492](https://github.com/jainal09/envdrift/issues/492)) ([#506](https://github.com/jainal09/envdrift/issues/506)) ([383084b](https://github.com/jainal09/envdrift/commit/383084b33b1c128d823cc924257f6abf17acecb8))
* resolve remaining Windows CI matrix failures ([#534](https://github.com/jainal09/envdrift/issues/534)) ([bf5bdf5](https://github.com/jainal09/envdrift/commit/bf5bdf56bc29afceb1a2653bdb26c68d85bd24b1))
* **scanner:** close native detection gaps (encodings, env-file shapes, over-broad ignores) ([#505](https://github.com/jainal09/envdrift/issues/505)) ([c42a357](https://github.com/jainal09/envdrift/commit/c42a3578b185cdf64e83a2be0b93a9a45eb851e1))
* **scanner:** decode git check-ignore output safely; mark aws e2e tests ([#531](https://github.com/jainal09/envdrift/issues/531)) ([4134c54](https://github.com/jainal09/envdrift/commit/4134c54ab4943b31ee26571798cff05fafda6576))
* **scanner:** emit portable SARIF (relative URIs, stable fingerprints, real metadata) ([#533](https://github.com/jainal09/envdrift/issues/533)) ([7d32051](https://github.com/jainal09/envdrift/commit/7d320512b4bce978312ed13b6823a5aefd978de6))
* **scanner:** stop trivy --skip-duplicate collapsing distinct findings ([#502](https://github.com/jainal09/envdrift/issues/502)) ([83f9540](https://github.com/jainal09/envdrift/commit/83f9540f2bc620305804021d2d2d1a3781052a69))
* **sops:** verify re-encryption results, honor explicit key flags, harden auto-install ([#521](https://github.com/jainal09/envdrift/issues/521)) ([49ff034](https://github.com/jainal09/envdrift/commit/49ff034b36b1d954c6c456ccb28dda13267e75a5))
* **sync:** copy env files byte-exact during encryption verify ([#518](https://github.com/jainal09/envdrift/issues/518)) ([2f48e8f](https://github.com/jainal09/envdrift/commit/2f48e8ffb3b9170ed95d7cedcfa38071057e86f9))
* **sync:** validate mappings loudly and surface real config errors ([#535](https://github.com/jainal09/envdrift/issues/535)) ([161a71a](https://github.com/jainal09/envdrift/commit/161a71ac49eb6904dd827debbc5d77e5c1b3ff9d))
* **tests:** make the Azure integration lane actually run against Lowkey-Vault ([#522](https://github.com/jainal09/envdrift/issues/522)) ([dcdd0b7](https://github.com/jainal09/envdrift/commit/dcdd0b7a7b09b2bbc19647c33ec698cb66919ed4))
* **validate:** align validate/diff verdicts with real pydantic-settings semantics ([#517](https://github.com/jainal09/envdrift/issues/517)) ([138819d](https://github.com/jainal09/envdrift/commit/138819ded5a051bc604ffb70ea6b25ec85fd6fb1))
* **vault:** map provider errors cleanly and render truthful sync status ([#530](https://github.com/jainal09/envdrift/issues/530)) ([a1a9341](https://github.com/jainal09/envdrift/commit/a1a93413d5b600b9be58149ce35ddea380310db3))
* **vault:** validate and normalize fetched key material before writing .env.keys ([#511](https://github.com/jainal09/envdrift/issues/511)) ([a7bf222](https://github.com/jainal09/envdrift/commit/a7bf22208f5a4159ce00794c1f729e7ad50cd907))
* **vault:** verification flows fail loudly, never mint keys, never mutate files ([#527](https://github.com/jainal09/envdrift/issues/527)) ([fc3d386](https://github.com/jainal09/envdrift/commit/fc3d386a53d44a040dcea4484846f6cc6309c621))
* **vscode:** working encrypt/status/start flows and truthful state reporting ([#513](https://github.com/jainal09/envdrift/issues/513)) ([11cf981](https://github.com/jainal09/envdrift/commit/11cf981105136bda430708f4fdcf04df9b41a499))


### Documentation

* fix broken recipes and remove nonexistent commands/config keys ([#528](https://github.com/jainal09/envdrift/issues/528)) ([cd4f362](https://github.com/jainal09/envdrift/commit/cd4f3628b18ecb3cd46149d267cceaced91f626d))

## [10.16.1](https://github.com/jainal09/envdrift/compare/v10.16.0...v10.16.1) (2026-06-12)


### Bug Fixes

* **lock:** use canonical encryption predicates so lock never blesses plaintext ([#470](https://github.com/jainal09/envdrift/issues/470)) ([#507](https://github.com/jainal09/envdrift/issues/507)) ([9658ada](https://github.com/jainal09/envdrift/commit/9658ada7e5446a07dbf8d2a5bdf558a2c22c4446))

## [10.16.0](https://github.com/jainal09/envdrift/compare/v10.15.1...v10.16.0) (2026-06-11)


### Features

* **guard:** warn when --json and --sarif are both passed ([#465](https://github.com/jainal09/envdrift/issues/465)) ([ec1613e](https://github.com/jainal09/envdrift/commit/ec1613e6f9219edc24764c93ffcd28ae1951cec8))


### Bug Fixes

* **config:** surface config/schema-load failures as clean errors, not tracebacks ([#462](https://github.com/jainal09/envdrift/issues/462)) ([c266eee](https://github.com/jainal09/envdrift/commit/c266eeefd70e8e977bf147cb9381bb1d7ea3b7e9))
* **encrypt:** refuse a filename dotenvx can't turn into a valid key (prevents secret lockout) ([#457](https://github.com/jainal09/envdrift/issues/457)) ([6a60a63](https://github.com/jainal09/envdrift/commit/6a60a63651e0c369dc2e76b9a02cc6c730590d6b))
* **guard,init:** clean errors for invalid --fail-on (json) and an unwritable init output ([#463](https://github.com/jainal09/envdrift/issues/463)) ([0c5ae5c](https://github.com/jainal09/envdrift/commit/0c5ae5cd775dc2a55bee19fac55f125d252e363e))
* **init:** prefix leading-underscore sanitized keys so the generated schema imports ([#460](https://github.com/jainal09/envdrift/issues/460)) ([ab127ad](https://github.com/jainal09/envdrift/commit/ab127ad6ab066eeee4d2f142f224f693e15085e5))
* **parser:** guard the shared read seam against directory and non-UTF-8 inputs ([#461](https://github.com/jainal09/envdrift/issues/461)) ([156297d](https://github.com/jainal09/envdrift/commit/156297df729bb638bbd63f3e9d9460cac4044b44))
* **partial-encryption:** refuse filenames dotenvx can't turn into a valid key ([#467](https://github.com/jainal09/envdrift/issues/467)) ([#468](https://github.com/jainal09/envdrift/issues/468)) ([cb68c97](https://github.com/jainal09/envdrift/commit/cb68c97729d6f1868dd868e888e7213f404713bf))
* **scanner:** don't discard all findings on a NUL byte (real secrets slip through guard) ([#456](https://github.com/jainal09/envdrift/issues/456)) ([9780d24](https://github.com/jainal09/envdrift/commit/9780d246f050fa3ee03f0e7d0fbd666da123a8e8))
* **validate:** enforce Pydantic field constraints so a rejected config can't pass ([#459](https://github.com/jainal09/envdrift/issues/459)) ([3918fcb](https://github.com/jainal09/envdrift/commit/3918fcbefe81f03fc549e8ac78db1884277c8abd))


### Documentation

* **init:** leading-underscore keys are aliased, not kept bare ([#467](https://github.com/jainal09/envdrift/issues/467)) ([#469](https://github.com/jainal09/envdrift/issues/469)) ([212dbc4](https://github.com/jainal09/envdrift/commit/212dbc4c8573bba031fce41a9f44f3b902b226f9))

## [10.15.1](https://github.com/jainal09/envdrift/compare/v10.15.0...v10.15.1) (2026-06-09)


### Bug Fixes

* **decrypt:** honest no-op on non-encrypted files, never corrupt them ([#447](https://github.com/jainal09/envdrift/issues/447)) ([580a2e4](https://github.com/jainal09/envdrift/commit/580a2e4674566a15d65ca1a50499e3bbbfdec802))
* **diff:** clean errors for directory/binary inputs and json error path ([#450](https://github.com/jainal09/envdrift/issues/450)) ([0298cbd](https://github.com/jainal09/envdrift/commit/0298cbd39e7b75f314eb229fcc05723a34403f48))
* **encrypt:** verify on-disk outcome and refuse content-free files ([#444](https://github.com/jainal09/envdrift/issues/444)) ([0a82183](https://github.com/jainal09/envdrift/commit/0a821830337833b993760ebc202b43982c4be2b8))
* **init/validate:** handle non-identifier & Unicode env keys end-to-end ([#449](https://github.com/jainal09/envdrift/issues/449)) ([25d6428](https://github.com/jainal09/envdrift/commit/25d6428c9cbddf3559bdfd7c47fab9415d68a3cb))

## [10.15.0](https://github.com/jainal09/envdrift/compare/v10.14.0...v10.15.0) (2026-06-09)


### Features

* **init:** print validate next-step; validate finds cwd schema by default ([#438](https://github.com/jainal09/envdrift/issues/438)) ([749fe18](https://github.com/jainal09/envdrift/commit/749fe188bbbfeee4333d01b150dd6ca2f78bc7bd))


### Bug Fixes

* **encrypt:** gitignore the dotenvx .env.keys after encrypting ([#437](https://github.com/jainal09/envdrift/issues/437)) ([71237de](https://github.com/jainal09/envdrift/commit/71237de2cda948b32c01a15af9b14328d58467a0))
* **guard:** make the findings table readable at narrow terminal widths ([#439](https://github.com/jainal09/envdrift/issues/439)) ([f4e7942](https://github.com/jainal09/envdrift/commit/f4e794236ba44ad9e0967649a90e0b4ca6eddf13))
* **push:** valid TOML enable-hint and quiet git noise outside a repo ([#440](https://github.com/jainal09/envdrift/issues/440)) ([733c3f4](https://github.com/jainal09/envdrift/commit/733c3f4ffbc97997bf9658c20f61e85eb1003eff))


### Documentation

* **claude:** add "Gotchas / hard-won lessons" section to CLAUDE.md ([#435](https://github.com/jainal09/envdrift/issues/435)) ([0f12151](https://github.com/jainal09/envdrift/commit/0f12151c28246a6e1a772cdb0b86e54bb2fa1aed))

## [10.14.0](https://github.com/jainal09/envdrift/compare/v10.13.9...v10.14.0) (2026-06-08)


### Features

* **validate:** honor [validation] config; drop dead secret_patterns ([#431](https://github.com/jainal09/envdrift/issues/431)) ([f16ef35](https://github.com/jainal09/envdrift/commit/f16ef35b27e86a4b97dcc49cd4f5cbd6c05e0d4d))


### Bug Fixes

* **sync:** treat empty .env.keys value as present; collision-safe backups ([#432](https://github.com/jainal09/envdrift/issues/432)) ([fd8b101](https://github.com/jainal09/envdrift/commit/fd8b1012c315ceadb63ec4e6abe8f368835688fa))
* **sync:** unify lock --verify-vault parser; activate already-decrypted profiles ([#433](https://github.com/jainal09/envdrift/issues/433)) ([cc8ed97](https://github.com/jainal09/envdrift/commit/cc8ed973f0913e1bfb7279085cda72911636b9f0))

## [10.13.9](https://github.com/jainal09/envdrift/compare/v10.13.8...v10.13.9) (2026-06-08)


### Documentation

* **changelog:** strip stray "cluster J" shorthand from release notes ([#428](https://github.com/jainal09/envdrift/issues/428)) ([0999683](https://github.com/jainal09/envdrift/commit/09996832f86b1dad4ffe227b918ef11d4b729298))

## [10.13.8](https://github.com/jainal09/envdrift/compare/v10.13.7...v10.13.8) (2026-06-08)


### Bug Fixes

* **agent:** harden watcher, lockcheck, registry, and stop reliability ([#413](https://github.com/jainal09/envdrift/issues/413)) ([#424](https://github.com/jainal09/envdrift/issues/424)) ([b9f9993](https://github.com/jainal09/envdrift/commit/b9f99939680b61274e60582c49b26caaa1e17297))
* **cli:** keep guard/diff machine output clean and unescape TOML in error messages ([#418](https://github.com/jainal09/envdrift/issues/418)) ([cbd2f56](https://github.com/jainal09/envdrift/commit/cbd2f566d14019068657214b52ab246b8902fb0a))
* **config:** defer guardian/partial validation; harden schema metadata isolation ([#425](https://github.com/jainal09/envdrift/issues/425)) ([f9ccd49](https://github.com/jainal09/envdrift/commit/f9ccd494dbf585eccf31c47d85eb85c5a625820b))
* **init:** generate safe, importable Python for keyword and non-identifier vars ([#423](https://github.com/jainal09/envdrift/issues/423)) ([e17a103](https://github.com/jainal09/envdrift/commit/e17a1037f6b8132e6f0ba0039e8eb2dea83dbfcc))
* normalize Windows path separators in git lookup and clear-file match ([#420](https://github.com/jainal09/envdrift/issues/420)) ([a8adbc9](https://github.com/jainal09/envdrift/commit/a8adbc9c687d542ec4e498d04b5f71e2a241f73d))
* **partial-encryption:** re-encrypt mixed-state .secret files to stop plaintext leak ([#416](https://github.com/jainal09/envdrift/issues/416)) ([34d7590](https://github.com/jainal09/envdrift/commit/34d759019c59e0093bfaa8405732d452c3ed054d))
* **scanner:** harden scanner/guard correctness against false negatives ([#413](https://github.com/jainal09/envdrift/issues/413)) ([#419](https://github.com/jainal09/envdrift/issues/419)) ([47fbd18](https://github.com/jainal09/envdrift/commit/47fbd18db94c4e32059a0425b5ebe0684bebe00d))
* **sops:** make encrypt idempotent and validate explicit config path ([#422](https://github.com/jainal09/envdrift/issues/422)) ([9439795](https://github.com/jainal09/envdrift/commit/9439795abd3e68dde4025085d4504b585358da42))
* **sync:** gitignore decrypted merge artifact and guard non-UTF-8 env reads ([#415](https://github.com/jainal09/envdrift/issues/415)) ([a4717b1](https://github.com/jainal09/envdrift/commit/a4717b1c6953feb520234e44ab5dae6c00b3c468))
* **vault:** wrap transport errors and coerce non-string HashiCorp values ([#417](https://github.com/jainal09/envdrift/issues/417)) ([e5696d9](https://github.com/jainal09/envdrift/commit/e5696d9f2290952f4871e663357063280715726e))


### Documentation

* **cli:** align sync/decrypt/push/init docs with real behavior ([#413](https://github.com/jainal09/envdrift/issues/413)) ([#421](https://github.com/jainal09/envdrift/issues/421)) ([d5edb2d](https://github.com/jainal09/envdrift/commit/d5edb2dde386012f756301270d252a76fa59aee4))

## [10.13.7](https://github.com/jainal09/envdrift/compare/v10.13.6...v10.13.7) (2026-06-07)


### Bug Fixes

* **ci:** gate vscode publish on env, not secrets, in step if ([#400](https://github.com/jainal09/envdrift/issues/400)) ([eca1a72](https://github.com/jainal09/envdrift/commit/eca1a723801a8dbd9b21108612b27e00a3a38b6b))
* **ci:** test env + vault image + fail-closed checksums + SHA pins + key cleanup ([#331](https://github.com/jainal09/envdrift/issues/331),[#332](https://github.com/jainal09/envdrift/issues/332),[#334](https://github.com/jainal09/envdrift/issues/334),[#365](https://github.com/jainal09/envdrift/issues/365),[#374](https://github.com/jainal09/envdrift/issues/374),[#348](https://github.com/jainal09/envdrift/issues/348)) ([#394](https://github.com/jainal09/envdrift/issues/394)) ([8a54859](https://github.com/jainal09/envdrift/commit/8a54859a0b99cd5a17e776773b574e41f3a1c6be))
* **parser:** export prefix + inline comments + vault quote convergence + init guard ([#351](https://github.com/jainal09/envdrift/issues/351),[#357](https://github.com/jainal09/envdrift/issues/357),[#356](https://github.com/jainal09/envdrift/issues/356),[#372](https://github.com/jainal09/envdrift/issues/372)) ([#385](https://github.com/jainal09/envdrift/issues/385)) ([6fa155e](https://github.com/jainal09/envdrift/commit/6fa155e6a80364513a506cdf6adf5660aeb8414d))
* **partial-encryption:** ciphertext-anchored is_file_encrypted + companion/utf-8 ([#352](https://github.com/jainal09/envdrift/issues/352),[#358](https://github.com/jainal09/envdrift/issues/358),[#371](https://github.com/jainal09/envdrift/issues/371)) ([#378](https://github.com/jainal09/envdrift/issues/378)) ([22431e4](https://github.com/jainal09/envdrift/commit/22431e4d879cc0d0ecf2cd53c18f2b0c0670d4a7))
* **scanner:** native-scanner false-positive/negative correctness ([#354](https://github.com/jainal09/envdrift/issues/354),[#355](https://github.com/jainal09/envdrift/issues/355),[#368](https://github.com/jainal09/envdrift/issues/368),[#369](https://github.com/jainal09/envdrift/issues/369),[#370](https://github.com/jainal09/envdrift/issues/370)) ([#377](https://github.com/jainal09/envdrift/issues/377)) ([eec72e2](https://github.com/jainal09/envdrift/commit/eec72e237612439672f40ebea897260a2a084ede))
* **scanner:** report all secrets per line via finditer ([#406](https://github.com/jainal09/envdrift/issues/406)) ([883fdb7](https://github.com/jainal09/envdrift/commit/883fdb7658a93c2958bb30427996c4cfbc2db8f6))
* **scanner:** structure-aware encryption detection in native scanner ([#404](https://github.com/jainal09/envdrift/issues/404)) ([f61d930](https://github.com/jainal09/envdrift/commit/f61d9304d5e8a3a00954dfb967fe9f603e0a01f7))
* **security:** redact secret previews in sync output + enforce GCP project boundary ([#348](https://github.com/jainal09/envdrift/issues/348)) ([#393](https://github.com/jainal09/envdrift/issues/393)) ([13aab54](https://github.com/jainal09/envdrift/commit/13aab548fefcc4a07cdb852590b230e63347deb1))
* **sops:** anchor metadata markers + correct exec-env invocation ([#324](https://github.com/jainal09/envdrift/issues/324), [#329](https://github.com/jainal09/envdrift/issues/329)) ([#350](https://github.com/jainal09/envdrift/issues/350)) ([b724cdf](https://github.com/jainal09/envdrift/commit/b724cdfbef3599b99f6c4708ddb14fda4aabaa3e))
* **sync:** atomic_write via mkstemp to block predictable-tmp symlink ([#405](https://github.com/jainal09/envdrift/issues/405)) ([3e9e40d](https://github.com/jainal09/envdrift/commit/3e9e40d2577b14aa072e568a979f3963d23a886e))
* **sync:** lock --check read-only + vault push --all correctness ([#303](https://github.com/jainal09/envdrift/issues/303),[#318](https://github.com/jainal09/envdrift/issues/318),[#325](https://github.com/jainal09/envdrift/issues/325),[#347](https://github.com/jainal09/envdrift/issues/347)) ([#376](https://github.com/jainal09/envdrift/issues/376)) ([5d550a5](https://github.com/jainal09/envdrift/commit/5d550a50e450398c766e85d63478acf5ac950dbd))
* **sync:** skip lone mismatched .env.&lt;env&gt; in auto-detect ([#407](https://github.com/jainal09/envdrift/issues/407)) ([906d438](https://github.com/jainal09/envdrift/commit/906d438ea6bd0e087919e04b9197e53e8e82b5c0))
* **sync:** validate DOTENV_PRIVATE_KEY env suffix on vault pull ([#403](https://github.com/jainal09/envdrift/issues/403)) ([d502f5d](https://github.com/jainal09/envdrift/commit/d502f5d93910de36ab172805a892576101470a68))
* vault auth-state + config correctness ([#304](https://github.com/jainal09/envdrift/issues/304)/[#305](https://github.com/jainal09/envdrift/issues/305)/[#308](https://github.com/jainal09/envdrift/issues/308)/[#313](https://github.com/jainal09/envdrift/issues/313)/[#326](https://github.com/jainal09/envdrift/issues/326)-328) ([#340](https://github.com/jainal09/envdrift/issues/340)) ([721f10e](https://github.com/jainal09/envdrift/commit/721f10e00134ee7a482e29ad9bbd75c0c9bc62e9))


### Documentation

* fix init --watch, per-mapping providers, and secret/data prefix claims ([#366](https://github.com/jainal09/envdrift/issues/366),[#367](https://github.com/jainal09/envdrift/issues/367),[#375](https://github.com/jainal09/envdrift/issues/375)) ([#392](https://github.com/jainal09/envdrift/issues/392)) ([8d655eb](https://github.com/jainal09/envdrift/commit/8d655ebb96e536d471361fdb718132600230daf6))

## [10.13.6](https://github.com/jainal09/envdrift/compare/v10.13.5...v10.13.6) (2026-06-05)


### Bug Fixes

* dotenvx decrypt/install hardening + agent status parse ([#309](https://github.com/jainal09/envdrift/issues/309)-312/[#320](https://github.com/jainal09/envdrift/issues/320)/[#323](https://github.com/jainal09/envdrift/issues/323)) ([#341](https://github.com/jainal09/envdrift/issues/341)) ([e368d91](https://github.com/jainal09/envdrift/commit/e368d9138b686032749a85d0ca47bed65e599fa5))

## [10.13.5](https://github.com/jainal09/envdrift/compare/v10.13.4...v10.13.5) (2026-06-05)


### Bug Fixes

* validator case-insensitivity, partial header, GuardConfig, git-secrets ([#306](https://github.com/jainal09/envdrift/issues/306)/[#314](https://github.com/jainal09/envdrift/issues/314)/[#316](https://github.com/jainal09/envdrift/issues/316)/[#322](https://github.com/jainal09/envdrift/issues/322)) ([#342](https://github.com/jainal09/envdrift/issues/342)) ([1a708f4](https://github.com/jainal09/envdrift/commit/1a708f4fc9b3dd65480e6eae285a3370c1397964))

## [10.13.4](https://github.com/jainal09/envdrift/compare/v10.13.3...v10.13.4) (2026-06-05)


### Bug Fixes

* resolve 6 security false-negatives (scanner/guard/sops/gitleaks) ([#337](https://github.com/jainal09/envdrift/issues/337)) ([f4521a0](https://github.com/jainal09/envdrift/commit/f4521a027533a66e28b588da59f447c81944a8c4))

## [10.13.3](https://github.com/jainal09/envdrift/compare/v10.13.2...v10.13.3) (2026-06-05)


### Documentation

* add CLAUDE.md engineering conventions + PR checklist ([#343](https://github.com/jainal09/envdrift/issues/343)) ([d1f7341](https://github.com/jainal09/envdrift/commit/d1f73417500d166c88b37c42886baa1971519c6f))

## [10.13.2](https://github.com/jainal09/envdrift/compare/v10.13.1...v10.13.2) (2026-06-05)


### Bug Fixes

* **test:** main Publish CI flake — gcp test reloads envdrift.vault and corrupts VaultProvider enum ([#338](https://github.com/jainal09/envdrift/issues/338)) ([a0300f3](https://github.com/jainal09/envdrift/commit/a0300f380b77f5612ab9875360ce9e93feb2e734))

## [10.13.1](https://github.com/jainal09/envdrift/compare/v10.13.0...v10.13.1) (2026-06-05)


### Bug Fixes

* **vault-sync:** auto-detect custom dotenv filenames without env_file ([#300](https://github.com/jainal09/envdrift/issues/300)) ([b428fdc](https://github.com/jainal09/envdrift/commit/b428fdc87aaaff7c8b192e99e8cf2515d72b4f18))

## [10.13.0](https://github.com/jainal09/envdrift/compare/v10.12.4...v10.13.0) (2026-06-04)


### Features

* **vault-sync:** support custom dotenv filenames via env_file ([#296](https://github.com/jainal09/envdrift/issues/296)) ([d102597](https://github.com/jainal09/envdrift/commit/d1025973a8796e67fe5fd5f69a90f08f7823c24f))


### Bug Fixes

* remove stale verify-vault sync config hint ([#294](https://github.com/jainal09/envdrift/issues/294)) ([a1367bc](https://github.com/jainal09/envdrift/commit/a1367bc4d8eea7b5721a75d40b31302e2ba426b5))

## [10.12.4](https://github.com/jainal09/envdrift/compare/v10.12.3...v10.12.4) (2026-06-03)


### Documentation

* fix 141 stale/incorrect claims across the docs (audit + lint-gated) ([#291](https://github.com/jainal09/envdrift/issues/291)) ([8952dc3](https://github.com/jainal09/envdrift/commit/8952dc327aefb29e49fb5dc4ddfeba5ad1d811fc))

## [10.12.3](https://github.com/jainal09/envdrift/compare/v10.12.2...v10.12.3) (2026-06-03)


### Documentation

* Env File Sync guide follow-ups ([#285](https://github.com/jainal09/envdrift/issues/285)) — card title, de-dup install, config link ([#287](https://github.com/jainal09/envdrift/issues/287)) ([916974e](https://github.com/jainal09/envdrift/commit/916974eac1cefe9354af478f3de19cadd1a1ffe5))

## [10.12.2](https://github.com/jainal09/envdrift/compare/v10.12.1...v10.12.2) (2026-06-03)


### Documentation

* **sops:** add dedicated SOPS backend guide + fix backend docs ([#288](https://github.com/jainal09/envdrift/issues/288)) ([8eb0e7e](https://github.com/jainal09/envdrift/commit/8eb0e7e999c04ae455185724a2060b4b2553f341))

## [10.12.1](https://github.com/jainal09/envdrift/compare/v10.12.0...v10.12.1) (2026-06-03)


### Documentation

* Env File Sync guide (crown-jewel rewrite/rename + top-level) + remove dead env_file_pattern ([#285](https://github.com/jainal09/envdrift/issues/285)) ([6e45c2a](https://github.com/jainal09/envdrift/commit/6e45c2a709dd777d1470a1ddae9e7132e419c442))

## [10.12.0](https://github.com/jainal09/envdrift/compare/v10.11.3...v10.12.0) (2026-06-02)


### Features

* **vault:** add config-free vault-pull command (symmetric to vault-push) ([#283](https://github.com/jainal09/envdrift/issues/283)) ([8c62fee](https://github.com/jainal09/envdrift/commit/8c62fee44fb543e1dccb1d7b80761344b319afb2))

## [10.11.3](https://github.com/jainal09/envdrift/compare/v10.11.2...v10.11.3) (2026-05-29)


### Bug Fixes

* **partial-encryption:** close remaining review items (S4, S2 hard block, committed-private-key, docs) ([#276](https://github.com/jainal09/envdrift/issues/276)) ([cd35710](https://github.com/jainal09/envdrift/commit/cd35710b2363ebd7d6e46101b96a097c8264351a))

## [10.11.2](https://github.com/jainal09/envdrift/compare/v10.11.1...v10.11.2) (2026-05-29)


### Bug Fixes

* **partial-encryption:** address sev5-9 — counts, alignment, --check, scanner, .env.keys ([#270](https://github.com/jainal09/envdrift/issues/270)) ([0f5f916](https://github.com/jainal09/envdrift/commit/0f5f916be96302f1b71d1bea91000411a9e4065f))

## [10.11.1](https://github.com/jainal09/envdrift/compare/v10.11.0...v10.11.1) (2026-05-29)


### Bug Fixes

* **deps:** resolve serialize-javascript security advisories ([#11](https://github.com/jainal09/envdrift/issues/11), [#20](https://github.com/jainal09/envdrift/issues/20)) ([#272](https://github.com/jainal09/envdrift/issues/272)) ([257e3d3](https://github.com/jainal09/envdrift/commit/257e3d3b35029df7144f3d1ed3eb8b9a30d57380))

## [10.11.0](https://github.com/jainal09/envdrift/compare/v10.10.1...v10.11.0) (2026-05-29)


### Features

* **partial-encryption:** add secrets-only mode + fix combined-file contract ([#267](https://github.com/jainal09/envdrift/issues/267)) ([f77801b](https://github.com/jainal09/envdrift/commit/f77801b9efd67ffd9ead958f4df341ababd5e6b5))

## [10.10.1](https://github.com/jainal09/envdrift/compare/v10.10.0...v10.10.1) (2026-05-19)


### Bug Fixes

* **diff:** normalize trivially-equivalent values before comparing ([#251](https://github.com/jainal09/envdrift/issues/251)) ([#252](https://github.com/jainal09/envdrift/issues/252)) ([5707cbe](https://github.com/jainal09/envdrift/commit/5707cbef0c23a8a06f85685e95e238a786b54021))

## [10.10.0](https://github.com/jainal09/envdrift/compare/v10.9.3...v10.10.0) (2026-05-19)


### Features

* **partial-encryption:** add secrets-only mode ([#249](https://github.com/jainal09/envdrift/issues/249)) ([142703c](https://github.com/jainal09/envdrift/commit/142703c8771c45f31279c5b2b5cbb118bca981dc))

## [10.9.3](https://github.com/jainal09/envdrift/compare/v10.9.2...v10.9.3) (2026-05-05)


### Bug Fixes

* **deps:** update module github.com/fsnotify/fsnotify to v1.10.0 ([#227](https://github.com/jainal09/envdrift/issues/227)) ([a25e627](https://github.com/jainal09/envdrift/commit/a25e627914c60cd8efd9dcd3041a337281cdf6ab))
* **release:** exclude component paths from root releases ([#231](https://github.com/jainal09/envdrift/issues/231)) ([4eb245d](https://github.com/jainal09/envdrift/commit/4eb245de03e6745f7c626db42b99e59ef337bd09))

## [10.9.2](https://github.com/jainal09/envdrift/compare/v10.9.1...v10.9.2) (2026-05-03)


### Bug Fixes

* **deps:** update module github.com/pelletier/go-toml/v2 to v2.3.1 ([#222](https://github.com/jainal09/envdrift/issues/222)) ([13e19db](https://github.com/jainal09/envdrift/commit/13e19dbb25075bc8e8afa0215d22a19a529fffe0))

## [10.9.1](https://github.com/jainal09/envdrift/compare/v10.9.0...v10.9.1) (2026-04-05)


### Bug Fixes

* **deps:** update module github.com/pelletier/go-toml/v2 to v2.3.0 ([#189](https://github.com/jainal09/envdrift/issues/189)) ([0a06fc4](https://github.com/jainal09/envdrift/commit/0a06fc4ffc09a5c6d690d4f60c6cf7c8fbbfc6f4))

## [10.9.0](https://github.com/jainal09/envdrift/compare/v10.8.0...v10.9.0) (2026-02-28)


### Features

* add universal installer for macOS, Linux, and Windows ([#156](https://github.com/jainal09/envdrift/issues/156)) ([3b70431](https://github.com/jainal09/envdrift/commit/3b704319959c8e289063b096d30011aee6bc9a1e))


### Bug Fixes

* prevent download() from clobbering caller variables in install.sh ([#159](https://github.com/jainal09/envdrift/issues/159)) ([bb76c56](https://github.com/jainal09/envdrift/commit/bb76c56281a30ded51ae1dd33ad47945069162cd))
* **release:** unblock release-please from legacy grouped PR title ([#162](https://github.com/jainal09/envdrift/issues/162)) ([8c0fb2d](https://github.com/jainal09/envdrift/commit/8c0fb2d73f0800a06a94104871609638142bcd97))
* resolve agent download URL from GitHub API instead of /releases/latest ([#158](https://github.com/jainal09/envdrift/issues/158)) ([47f862b](https://github.com/jainal09/envdrift/commit/47f862be7d0a9ef2e8c645b511b6dce5a520d614))
* **vscode:** update stale pip install references to universal installer ([#161](https://github.com/jainal09/envdrift/issues/161)) ([078eb5f](https://github.com/jainal09/envdrift/commit/078eb5f72c5aac05c7566a62d6947cb9203d2567))

## [10.8.0](https://github.com/jainal09/envdrift/compare/v10.7.0...v10.8.0) (2026-02-21)


### Features

* **release:** add multi-package release-please configuration ([#140](https://github.com/jainal09/envdrift/issues/140)) ([338ba6a](https://github.com/jainal09/envdrift/commit/338ba6a88364ffd057d848bdf15c6c5d49b4dc92))

## [10.7.0](https://github.com/jainal09/envdrift/compare/v10.6.0...v10.7.0) (2026-01-25)


### Features

* **agent:** add Phase 2D - per-project watching with individual configs ([#124](https://github.com/jainal09/envdrift/issues/124)) ([f7150b9](https://github.com/jainal09/envdrift/commit/f7150b91c9dd7fb2e8c22c1551b6a743de2ba148))
* **vscode:** add Phase 2E - agent status indicator ([#125](https://github.com/jainal09/envdrift/issues/125)) ([532edf1](https://github.com/jainal09/envdrift/commit/532edf133390c0c43825d17bdbdc2843674dd3bc))

## [10.6.0](https://github.com/jainal09/envdrift/compare/v10.5.0...v10.6.0) (2026-01-23)


### Features

* **guard:** improve determinism, deduplication accuracy, and UX ([#120](https://github.com/jainal09/envdrift/issues/120)) ([dc3893c](https://github.com/jainal09/envdrift/commit/dc3893cb10ac9b0e5071fa56d6130de86150cd0c))

## [10.5.0](https://github.com/jainal09/envdrift/compare/v10.4.0...v10.5.0) (2026-01-23)


### Features

* **agent:** Phase 2B - install command ([#111](https://github.com/jainal09/envdrift/issues/111)) ([f6ce51e](https://github.com/jainal09/envdrift/commit/f6ce51e523887288d74be004aaadc6eef067680d))

## [10.4.0](https://github.com/jainal09/envdrift/compare/v10.3.0...v10.4.0) (2026-01-23)


### Features

* **guard:** add --skip-gitignored option to filter findings from gitignored files ([#118](https://github.com/jainal09/envdrift/issues/118)) ([6a9030c](https://github.com/jainal09/envdrift/commit/6a9030cee57d8da156dfaf849ba29164c666bf11))

## [10.3.0](https://github.com/jainal09/envdrift/compare/v10.2.1...v10.3.0) (2026-01-22)


### Features

* **guard:** add Talisman, Trivy, and Infisical scanners ([#113](https://github.com/jainal09/envdrift/issues/113)) ([d8b078a](https://github.com/jainal09/envdrift/commit/d8b078a3c5922b822e578d1eea5af3e6ae29a152))

## [10.2.1](https://github.com/jainal09/envdrift/compare/v10.2.0...v10.2.1) (2026-01-18)


### Documentation

* add community health files ([#108](https://github.com/jainal09/envdrift/issues/108)) ([89f90f4](https://github.com/jainal09/envdrift/commit/89f90f48f276dbdf95a99f07c0e2bffa209d98ff))

## [10.2.0](https://github.com/jainal09/envdrift/compare/v10.1.0...v10.2.0) (2026-01-18)


### Features

* **agent:** Phase 2A - Project Registration & Guardian Config ([#103](https://github.com/jainal09/envdrift/issues/103)) ([d2e7625](https://github.com/jainal09/envdrift/commit/d2e76256ed94c665b6bd8afabafa787191013494))

## [10.1.0](https://github.com/jainal09/envdrift/compare/v10.0.0...v10.1.0) (2026-01-18)


### Features

* **encryption:** add opt-in smart encryption to skip unchanged files ([#102](https://github.com/jainal09/envdrift/issues/102)) ([8f9c34c](https://github.com/jainal09/envdrift/commit/8f9c34c5a85000b983a1ec3384900aade991ae1f))


### Bug Fixes

* **docs:** update release process guide ([#98](https://github.com/jainal09/envdrift/issues/98)) ([c3d4ef8](https://github.com/jainal09/envdrift/commit/c3d4ef83a31788a31e277a977d4b36a5e4c0ebba))

## v9.0.0

### Breaking Changes

* `auto_install` for dotenvx and SOPS is now opt-in. Set
  `encryption.dotenvx.auto_install = true` and/or
  `encryption.sops.auto_install = true` to restore auto-install behavior.

### Added

* **Windows filename validation**: envdrift now detects problematic filenames
  like `.env.local` that cause dotenvx to fail on Windows with "Input string
  must contain hex characters" error. A clear error message with workaround
  suggestions is shown.
* **Cross-platform line ending normalization**: Automatically converts CRLF
  line endings to LF before encryption/decryption for seamless cross-platform
  compatibility.
* **Improved error detection**: Added detection for hex parsing errors in
  dotenvx output that were previously silently ignored.
* **Duplicate header cleanup**: When encrypting files that were renamed (e.g.,
  `.env.local` → `.env.localenv`), envdrift now automatically removes mismatched
  dotenvx header blocks that would otherwise cause duplicate headers.
