package main

import (
	"errors"
	"flag"
	"fmt"
	"strings"
)

func (a *App) cmdCompletion(args []string) error {
	fs := flag.NewFlagSet("completion", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	if err := parseFlagsInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: 0x40 completion <bash|zsh|fish>")
	}

	shell := strings.ToLower(strings.TrimSpace(fs.Arg(0)))
	switch shell {
	case "bash":
		_, err := fmt.Fprint(a.Stdout, bashCompletionScript)
		return err
	case "zsh":
		_, err := fmt.Fprint(a.Stdout, zshCompletionScript)
		return err
	case "fish":
		_, err := fmt.Fprint(a.Stdout, fishCompletionScript)
		return err
	default:
		return fmt.Errorf("unsupported shell %q (supported: bash, zsh, fish)", shell)
	}
}

const bashCompletionScript = `# bash completion for 0x40 Cloud CLI
# Usage: source <(0x40 completion bash)

_0x40_completions() {
    local cur prev words cword
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"

    local commands="login whoami ls mkdir put get rm share sync bisync versions restore keygen decrypt rescue completion version help"
    local global_flags="--json --help --version"

    local cmd=""
    local i
    for ((i = 1; i < COMP_CWORD; i++)); do
        case "${COMP_WORDS[i]}" in
            --json|--json=*) continue ;;
            -*) continue ;;
            *)
                cmd="${COMP_WORDS[i]}"
                break
                ;;
        esac
    done

    if [[ -z "$cmd" ]]; then
        if [[ "$cur" == -* ]]; then
            COMPREPLY=( $(compgen -W "$global_flags" -- "$cur") )
        else
            COMPREPLY=( $(compgen -W "$commands" -- "$cur") )
        fi
        return 0
    fi

    case "$prev" in
        --conflict)
            COMPREPLY=( $(compgen -W "keep-both local remote" -- "$cur") )
            return 0
            ;;
        --out|--source|--key|--pq-key)
            COMPREPLY=( $(compgen -f -- "$cur") )
            return 0
            ;;
    esac

    case "$cmd" in
        login)
            COMPREPLY=( $(compgen -W "--url --token --token-stdin --json" -- "$cur") )
            ;;
        whoami)
            COMPREPLY=( $(compgen -W "--json" -- "$cur") )
            ;;
        ls)
            COMPREPLY=( $(compgen -W "--json" -- "$cur") )
            ;;
        mkdir)
            COMPREPLY=( $(compgen -W "--json" -- "$cur") )
            ;;
        put)
            if [[ "$cur" == -* ]]; then
                COMPREPLY=( $(compgen -W "--name --share --copy --ttl --burn --limit --password --password-stdin --json" -- "$cur") )
            else
                COMPREPLY=( $(compgen -f -- "$cur") )
            fi
            ;;
        get)
            if [[ "$cur" == -* ]]; then
                COMPREPLY=( $(compgen -W "--pq-key --key-stdin --json" -- "$cur") )
            else
                COMPREPLY=( $(compgen -f -- "$cur") )
            fi
            ;;
        rm)
            COMPREPLY=( $(compgen -W "--folder --json" -- "$cur") )
            ;;
        share)
            COMPREPLY=( $(compgen -W "--ttl --limit --burn --password --password-stdin --copy --json" -- "$cur") )
            ;;
        sync)
            if [[ "$cur" == -* ]]; then
                COMPREPLY=( $(compgen -W "--delete --dry-run --json" -- "$cur") )
            else
                COMPREPLY=( $(compgen -d -- "$cur") )
            fi
            ;;
        bisync)
            if [[ "$cur" == -* ]]; then
                COMPREPLY=( $(compgen -W "--watch --interval --dry-run --conflict --reset-state --json" -- "$cur") )
            else
                COMPREPLY=( $(compgen -d -- "$cur") )
            fi
            ;;
        versions)
            COMPREPLY=( $(compgen -W "--json" -- "$cur") )
            ;;
        restore)
            COMPREPLY=( $(compgen -W "--json" -- "$cur") )
            ;;
        keygen)
            COMPREPLY=( $(compgen -W "--out --force --json" -- "$cur") )
            ;;
        decrypt)
            if [[ "$cur" == -* ]]; then
                COMPREPLY=( $(compgen -W "--key --key-stdin --zk-key --zk-key-stdin --object-key --json" -- "$cur") )
            else
                COMPREPLY=( $(compgen -f -- "$cur") )
            fi
            ;;
        rescue)
            COMPREPLY=( $(compgen -W "--source --key --key-stdin --out --verify-only --user --versions --s3 --s3-bucket --s3-endpoint --s3-region --s3-access-key --s3-secret-key --s3-prefix --s3-path-style --json" -- "$cur") )
            ;;
        completion)
            COMPREPLY=( $(compgen -W "bash zsh fish" -- "$cur") )
            ;;
        version|help)
            COMPREPLY=( $(compgen -W "--json" -- "$cur") )
            ;;
    esac
}

complete -F _0x40_completions 0x40
`

const zshCompletionScript = `#compdef 0x40
# zsh completion for 0x40 Cloud CLI
# Usage: source <(0x40 completion zsh)

_0x40() {
    local -a commands
    commands=(
        'login:Validate and save server URL and Personal Access Token'
        'whoami:Show authenticated user, storage quota, and backend'
        'ls:List remote files and folders'
        'mkdir:Create a remote folder'
        'put:Upload a local file or stdin stream'
        'get:Download a remote file (supports --pq-key E2EE decryption)'
        'rm:Delete a remote file or folder'
        'share:Create a public share link'
        'sync:One-way recursive sync from local-dir to remote-dir'
        'bisync:Two-way sync between local-dir and remote-dir with watch & conflict handling'
        'versions:List historical CoW versions of a file'
        'restore:Restore a historical CoW version as current'
        'keygen:Generate an offline hybrid X25519 + ML-KEM-768 keypair'
        'decrypt:Decrypt a .0x40enc Post-Quantum E2EE file locally'
        'rescue:Offline disaster recovery from local storage dump or S3 bucket'
        'completion:Generate shell completion script (bash, zsh, fish)'
        'version:Print CLI version'
        'help:Show help message'
    )

    _arguments -C \
        '--json[Output structured JSON]' \
        '(-h --help)'{-h,--help}'[Show help message]' \
        '(-v --version)'{-v,--version}'[Print CLI version]' \
        '1:command:->cmd' \
        '*::args:->args'

    case "$state" in
        cmd)
            _describe -t commands '0x40 commands' commands
            ;;
        args)
            case "${words[1]}" in
                login)
                    _arguments \
                        '--url[Server base URL]:url:' \
                        '--token[Personal Access Token]:token:' \
                        '--token-stdin[Read Personal Access Token from stdin]' \
                        '--json[Output structured JSON]'
                    ;;
                whoami|ls|mkdir|versions|restore|version|help)
                    _arguments '--json[Output structured JSON]'
                    ;;
                put)
                    _arguments \
                        '--name[Override remote filename]:filename:' \
                        '--share[Create a public share link after upload]' \
                        '--copy[Copy share link URL to clipboard (requires --share)]' \
                        '--ttl[Share expiration duration (e.g. 1h, 24h, 7d)]:duration:' \
                        '--burn[Burn share link after first download]' \
                        '--limit[Maximum download count]:count:' \
                        '--password[Protect share link with a password]:password:' \
                        '--password-stdin[Read share link password from stdin]' \
                        '--json[Output structured JSON]' \
                        '1:local file:_files' \
                        '2:remote path:'
                    ;;
                get)
                    _arguments \
                        '--pq-key[Post-Quantum private key or recovery kit file]:key:_files' \
                        '--key-stdin[Read Post-Quantum private key from stdin]' \
                        '--json[Output structured JSON]' \
                        '1:remote path or UUID:' \
                        '2:local destination:_files'
                    ;;
                rm)
                    _arguments \
                        '--folder[Delete a remote folder recursively]' \
                        '--json[Output structured JSON]' \
                        '1:remote path or UUID:'
                    ;;
                share)
                    _arguments \
                        '--ttl[Share expiration duration (e.g. 1h, 24h, 7d)]:duration:' \
                        '--limit[Maximum download count]:count:' \
                        '--burn[Burn share link after first download]' \
                        '--password[Protect share link with a password]:password:' \
                        '--password-stdin[Read share link password from stdin]' \
                        '--copy[Copy share URL to system clipboard]' \
                        '--json[Output structured JSON]' \
                        '1:remote path or UUID:'
                    ;;
                sync)
                    _arguments \
                        '--delete[Delete remote files missing locally]' \
                        '--dry-run[Preview sync actions without mutating remote]' \
                        '--json[Output structured JSON]' \
                        '1:local directory:_files -/' \
                        '2:remote directory:'
                    ;;
                bisync)
                    _arguments \
                        '--watch[Continuously poll and re-sync on an interval]' \
                        '--interval[Polling interval for --watch (default 5s)]:duration:' \
                        '--dry-run[Preview actions without modifying local or remote files]' \
                        '--conflict[Conflict resolution strategy]:strategy:(keep-both local remote)' \
                        '--reset-state[Reset saved bisync state when switching remote-dir]' \
                        '--json[Output structured JSON]' \
                        '1:local directory:_files -/' \
                        '2:remote directory:'
                    ;;
                keygen)
                    _arguments \
                        '--out[Write Recovery Kit file with 0600 permissions]:file:_files' \
                        '--force[Overwrite existing Recovery Kit file when used with --out]' \
                        '--json[Output structured JSON]'
                    ;;
                decrypt)
                    _arguments \
                        '--key[Post-Quantum private key or recovery kit file]:key:_files' \
                        '--key-stdin[Read Post-Quantum private key from stdin]' \
                        '--zk-key[Zero-Knowledge symmetric share key (#key= fragment or @file)]:zk-key:' \
                        '--zk-key-stdin[Read Zero-Knowledge symmetric share key from stdin]' \
                        '--object-key[Storage object key]:object-key:' \
                        '--json[Output structured JSON]' \
                        '1:input file:_files' \
                        '2:output file:_files'
                    ;;
                rescue)
                    _arguments \
                        '--source[Local storage dump directory]:dir:_files -/' \
                        '--key[Post-Quantum private key or recovery kit file]:key:_files' \
                        '--key-stdin[Read Post-Quantum private key from stdin]' \
                        '--out[Destination directory for restored files]:dir:_files -/' \
                        '--verify-only[Verify all files without writing plaintext]' \
                        '--user[Restore/verify only files belonging to username]:username:' \
                        '--versions[Also restore/verify historical file versions]' \
                        '--s3[Rescue directly from an S3-compatible bucket]' \
                        '--s3-bucket[S3 bucket name]:bucket:' \
                        '--s3-endpoint[Custom S3 endpoint URL]:endpoint:' \
                        '--s3-region[S3 region (default us-east-1)]:region:' \
                        '--s3-access-key[S3 access key ID]:key:' \
                        '--s3-secret-key[S3 secret access key]:secret:' \
                        '--s3-prefix[S3 object key prefix]:prefix:' \
                        '--s3-path-style[Use path-style S3 addressing]' \
                        '--json[Output structured JSON]'
                    ;;
                completion)
                    _arguments '1:shell:(bash zsh fish)'
                    ;;
            esac
            ;;
    esac
}

compdef _0x40 0x40
`

const fishCompletionScript = `# fish completion for 0x40 Cloud CLI
# Usage: 0x40 completion fish | source

# Global flags
complete -c 0x40 -l json -d 'Output structured JSON'
complete -c 0x40 -s h -l help -d 'Show help message'
complete -c 0x40 -s v -l version -d 'Print CLI version'

# Subcommands
complete -c 0x40 -f -n '__fish_use_subcommand' -a 'login' -d 'Validate and save server URL and PAT'
complete -c 0x40 -f -n '__fish_use_subcommand' -a 'whoami' -d 'Show authenticated user, storage quota, and backend'
complete -c 0x40 -f -n '__fish_use_subcommand' -a 'ls' -d 'List remote files and folders'
complete -c 0x40 -f -n '__fish_use_subcommand' -a 'mkdir' -d 'Create a remote folder'
complete -c 0x40 -f -n '__fish_use_subcommand' -a 'put' -d 'Upload a local file or stdin stream'
complete -c 0x40 -f -n '__fish_use_subcommand' -a 'get' -d 'Download a remote file'
complete -c 0x40 -f -n '__fish_use_subcommand' -a 'rm' -d 'Delete a remote file or folder'
complete -c 0x40 -f -n '__fish_use_subcommand' -a 'share' -d 'Create a public share link'
complete -c 0x40 -f -n '__fish_use_subcommand' -a 'sync' -d 'One-way recursive sync local-dir to remote-dir'
complete -c 0x40 -f -n '__fish_use_subcommand' -a 'bisync' -d 'Two-way sync with watch, .0x40ignore, and conflict handling'
complete -c 0x40 -f -n '__fish_use_subcommand' -a 'versions' -d 'List historical CoW versions of a file'
complete -c 0x40 -f -n '__fish_use_subcommand' -a 'restore' -d 'Restore a historical CoW file version'
complete -c 0x40 -f -n '__fish_use_subcommand' -a 'keygen' -d 'Generate offline X25519 + ML-KEM-768 keypair'
complete -c 0x40 -f -n '__fish_use_subcommand' -a 'decrypt' -d 'Decrypt a .0x40enc PQ E2EE file locally'
complete -c 0x40 -f -n '__fish_use_subcommand' -a 'rescue' -d 'Offline disaster recovery from local dir or S3'
complete -c 0x40 -f -n '__fish_use_subcommand' -a 'completion' -d 'Output shell autocompletion script'
complete -c 0x40 -f -n '__fish_use_subcommand' -a 'version' -d 'Print CLI version'
complete -c 0x40 -f -n '__fish_use_subcommand' -a 'help' -d 'Show help message'

# login
complete -c 0x40 -n '__fish_seen_subcommand_from login' -l url -r -d 'Server base URL'
complete -c 0x40 -n '__fish_seen_subcommand_from login' -l token -r -d 'Personal Access Token'
complete -c 0x40 -n '__fish_seen_subcommand_from login' -l token-stdin -d 'Read Personal Access Token from stdin'

# put
complete -c 0x40 -n '__fish_seen_subcommand_from put' -l name -r -d 'Override remote filename'
complete -c 0x40 -n '__fish_seen_subcommand_from put' -l share -d 'Create a public share link after upload'
complete -c 0x40 -n '__fish_seen_subcommand_from put' -l copy -d 'Copy share link URL to clipboard (requires --share)'
complete -c 0x40 -n '__fish_seen_subcommand_from put' -l ttl -r -d 'Share expiration duration (e.g. 1h, 24h, 7d)'
complete -c 0x40 -n '__fish_seen_subcommand_from put' -l burn -d 'Burn share link after first download'
complete -c 0x40 -n '__fish_seen_subcommand_from put' -l limit -r -d 'Maximum download count'
complete -c 0x40 -n '__fish_seen_subcommand_from put' -l password -r -d 'Protect share link with a password'
complete -c 0x40 -n '__fish_seen_subcommand_from put' -l password-stdin -d 'Read share link password from stdin'

# get
complete -c 0x40 -n '__fish_seen_subcommand_from get' -l pq-key -r -F -d 'Post-Quantum private key or recovery kit file'
complete -c 0x40 -n '__fish_seen_subcommand_from get' -l key-stdin -d 'Read Post-Quantum private key from stdin'

# rm
complete -c 0x40 -n '__fish_seen_subcommand_from rm' -l folder -d 'Delete a remote folder recursively'

# share
complete -c 0x40 -n '__fish_seen_subcommand_from share' -l ttl -r -d 'Share expiration duration (e.g. 1h, 24h, 7d)'
complete -c 0x40 -n '__fish_seen_subcommand_from share' -l limit -r -d 'Maximum download count'
complete -c 0x40 -n '__fish_seen_subcommand_from share' -l burn -d 'Burn share link after first download'
complete -c 0x40 -n '__fish_seen_subcommand_from share' -l password -r -d 'Protect share link with a password'
complete -c 0x40 -n '__fish_seen_subcommand_from share' -l password-stdin -d 'Read share link password from stdin'
complete -c 0x40 -n '__fish_seen_subcommand_from share' -l copy -d 'Copy share URL to system clipboard'

# sync
complete -c 0x40 -n '__fish_seen_subcommand_from sync' -l delete -d 'Delete remote files missing locally'
complete -c 0x40 -n '__fish_seen_subcommand_from sync' -l dry-run -d 'Preview sync actions without uploading or deleting'

# bisync
complete -c 0x40 -n '__fish_seen_subcommand_from bisync' -l watch -d 'Continuously poll and re-sync on an interval'
complete -c 0x40 -n '__fish_seen_subcommand_from bisync' -l interval -r -d 'Polling interval for --watch (default 5s)'
complete -c 0x40 -n '__fish_seen_subcommand_from bisync' -l dry-run -d 'Preview actions without modifying files'
complete -c 0x40 -n '__fish_seen_subcommand_from bisync' -l conflict -r -f -a 'keep-both local remote' -d 'Conflict resolution strategy'
complete -c 0x40 -n '__fish_seen_subcommand_from bisync' -l reset-state -d 'Reset saved bisync state when switching remote-dir'

# keygen
complete -c 0x40 -n '__fish_seen_subcommand_from keygen' -l out -r -F -d 'Write Recovery Kit file (mode 0600)'
complete -c 0x40 -n '__fish_seen_subcommand_from keygen' -l force -d 'Overwrite existing Recovery Kit file when used with --out'

# decrypt
complete -c 0x40 -n '__fish_seen_subcommand_from decrypt' -l key -r -F -d 'Post-Quantum private key or recovery kit file'
complete -c 0x40 -n '__fish_seen_subcommand_from decrypt' -l key-stdin -d 'Read Post-Quantum private key from stdin'
complete -c 0x40 -n '__fish_seen_subcommand_from decrypt' -l zk-key -r -d 'Zero-Knowledge symmetric share key (#key= or @file)'
complete -c 0x40 -n '__fish_seen_subcommand_from decrypt' -l zk-key-stdin -d 'Read Zero-Knowledge symmetric share key from stdin'
complete -c 0x40 -n '__fish_seen_subcommand_from decrypt' -l object-key -r -d 'Storage object key'

# rescue
complete -c 0x40 -n '__fish_seen_subcommand_from rescue' -l source -r -a '(__fish_complete_directories)' -d 'Local storage dump directory'
complete -c 0x40 -n '__fish_seen_subcommand_from rescue' -l key -r -F -d 'Post-Quantum private key or recovery kit file'
complete -c 0x40 -n '__fish_seen_subcommand_from rescue' -l key-stdin -d 'Read Post-Quantum private key from stdin'
complete -c 0x40 -n '__fish_seen_subcommand_from rescue' -l out -r -a '(__fish_complete_directories)' -d 'Destination directory for restored files'
complete -c 0x40 -n '__fish_seen_subcommand_from rescue' -l verify-only -d 'Verify all files without writing plaintext'
complete -c 0x40 -n '__fish_seen_subcommand_from rescue' -l user -r -d 'Filter by username'
complete -c 0x40 -n '__fish_seen_subcommand_from rescue' -l versions -d 'Also restore/verify historical file versions'
complete -c 0x40 -n '__fish_seen_subcommand_from rescue' -l s3 -d 'Rescue directly from an S3-compatible bucket'
complete -c 0x40 -n '__fish_seen_subcommand_from rescue' -l s3-bucket -r -d 'S3 bucket name (fallback: S3_BUCKET)'
complete -c 0x40 -n '__fish_seen_subcommand_from rescue' -l s3-endpoint -r -d 'Custom S3 endpoint URL (fallback: S3_ENDPOINT)'
complete -c 0x40 -n '__fish_seen_subcommand_from rescue' -l s3-region -r -d 'S3 region (fallback: S3_REGION)'
complete -c 0x40 -n '__fish_seen_subcommand_from rescue' -l s3-access-key -r -d 'S3 access key ID (fallback: S3_ACCESS_KEY)'
complete -c 0x40 -n '__fish_seen_subcommand_from rescue' -l s3-secret-key -r -d 'S3 secret access key (fallback: S3_SECRET_KEY)'
complete -c 0x40 -n '__fish_seen_subcommand_from rescue' -l s3-prefix -r -d 'S3 object key prefix (fallback: S3_PREFIX)'
complete -c 0x40 -n '__fish_seen_subcommand_from rescue' -l s3-path-style -d 'Use path-style S3 addressing (fallback: S3_USE_PATH_STYLE)'

# completion
complete -c 0x40 -f -n '__fish_seen_subcommand_from completion' -a 'bash zsh fish' -d 'Target shell'
`
