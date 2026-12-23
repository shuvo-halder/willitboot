# bash completion for willitboot
# Install: /usr/share/bash-completion/completions/willitboot

_willitboot_checks="fstab crypttab boot efi disk storage systemd services ssh network certs dkms security time swap raidconf bootdeps packages"

_willitboot() {
    local cur prev words cword
    _init_completion || return

    case "$prev" in
        --root|--config)
            _filedir
            return
            ;;
        --only)
            # Complete comma-separated check names, keeping the prefix.
            local prefix="${cur%,*}"
            local last="${cur##*,}"
            if [[ "$cur" == *,* ]]; then
                COMPREPLY=( $(compgen -W "$_willitboot_checks" -- "$last" \
                    | sed "s/^/${prefix},/") )
            else
                COMPREPLY=( $(compgen -W "$_willitboot_checks" -- "$cur") )
            fi
            # No trailing space: user may add ",another-check".
            compopt -o nospace 2>/dev/null || true
            return
            ;;
    esac

    if [[ "$cur" == --only=* ]]; then
        local value="${cur#--only=}"
        local prefix="${value%,*}"
        local last="${value##*,}"
        if [[ "$value" == *,* ]]; then
            COMPREPLY=( $(compgen -W "$_willitboot_checks" -- "$last" \
                | sed "s|^|--only=${prefix},|") )
        else
            COMPREPLY=( $(compgen -W "$_willitboot_checks" -- "$value" \
                | sed "s|^|--only=|") )
        fi
        compopt -o nospace 2>/dev/null || true
        return
    fi

    if [[ "$cur" == -* ]]; then
        COMPREPLY=( $(compgen -W "--help --json --quiet --no-color --root --config --only --fix --yes --install-timer --uninstall-timer --notify --history --no-history --version" -- "$cur") )
        return
    fi
}

complete -F _willitboot willitboot
