# Source from Bash or Zsh. Each source adds that checkout to this shell session.
if [ -n "${ZSH_VERSION-}" ]; then
    eval '_project_completion_source=${(%):-%x}'
elif [ -n "${BASH_VERSION-}" ]; then
    _project_completion_source=${BASH_SOURCE[0]}
else
    return
fi
typeset -a _project_completion_roots
_project_completion_root=$(CDPATH='' cd -- "$(dirname -- "$_project_completion_source")/.." >/dev/null && pwd -P)
_project_completion_roots+=("$_project_completion_root")
unset _project_completion_source

_project_completion_build_dir()
{
    local command_path=$1 directory
    case "$command_path" in
        */*) ;;
        *) command_path=$(command -v "$command_path") || return 1 ;;
    esac
    directory=$(CDPATH='' cd -- "$(dirname -- "$command_path")" >/dev/null && pwd -P) || return 1
    local root
    for root in "${_project_completion_roots[@]}"; do
        if [ "$directory" = "$root" ] && [ -f "$directory/build.cmake" ]; then
            printf '%s\n' "$directory"
            return
        fi
    done
    return 1
}

_project_completion_make_dir()
{
    local directory destination root
    directory=$(pwd -P)
    while [ "$#" -gt 0 ]; do
        case "$1" in
            -C|--directory)
                shift
                [ "$#" -gt 0 ] || return 1
                destination=$1
                ;;
            -C?*) destination=${1#-C} ;;
            --directory=*) destination=${1#*=} ;;
            -f|-f?*|--file*|--makefile*) return 1 ;;
            *) shift; continue ;;
        esac
        directory=$(CDPATH='' cd -- "$directory" >/dev/null && CDPATH='' cd -- "$destination" >/dev/null && pwd -P) || return 1
        shift
    done
    for root in "${_project_completion_roots[@]}"; do
        if { [ "$directory" = "$root" ] || [ "$directory" = "$root/linux" ]; } &&
            [ -f "$directory/Makefile" ]; then
            printf '%s\n' "$directory"
            return
        fi
    done
    return 1
}

_project_completion_candidates()
{
    local launcher=$1 directory=$2 fragment=$3
    if [ "$launcher" = make ]; then
        MAKEFLAGS='' MFLAGS='' MAKEFILES='' command make --no-print-directory -s -C "$directory" \
            completion-list PROFILE=debug CROSS_COMPILE= LLVM=0 2>/dev/null |
            awk -v prefix="$fragment" 'index($0, prefix) == 1'
    else
        "$directory/build.sh" --completion-list "$fragment" 2>/dev/null
    fi
}

_project_completion_path_option()
{
    case "$1" in
        BARE_SOURCE|BARE_OUTPUT|BINUTILS|SYSROOT|KDIR|WSL_DIR|VCTOOLS|WINSDK) return 0 ;;
        *) return 1 ;;
    esac
}

_pagewalkerctl_completion_candidates()
{
    local fragment=$1 argument='' kernel=0 inspect=0 operands=0 end_options=0 word letters option
    local candidate_prefix='' candidate
    local -a candidates=()
    shift
    for word in "$@"; do
        if [ -n "$argument" ]; then
            argument=''
            continue
        fi
        if [ "$end_options" = 1 ]; then
            operands=$((operands + 1))
            continue
        fi
        case "$word" in
            --) end_options=1 ;;
            --kernel) kernel=1 ;;
            --inspect) inspect=1 ;;
            --format|--cols|--group) argument=${word#--} ;;
            --*) ;;
            -?*)
                letters=${word#-}
                while [ -n "$letters" ]; do
                    option=${letters%"${letters#?}"}
                    letters=${letters#?}
                    case "$option" in
                        k) kernel=1 ;;
                        f|w|g)
                            if [ -z "$letters" ]; then
                                argument=$option
                            fi
                            break
                            ;;
                    esac
                done
                ;;
            *) operands=$((operands + 1)) ;;
        esac
    done

    if [ "$end_options" = 0 ] && [ -z "$argument" ]; then
        if [ "$inspect" = 1 ] && [[ "$fragment" = -* ]]; then
            candidates=(-h -k --help --kernel)
        else
            case "$fragment" in
                --format=*) argument=format; candidate_prefix=--format=; fragment=${fragment#*=} ;;
                -f?*) argument=f; candidate_prefix=-f; fragment=${fragment#-f} ;;
                --*=*|-w?*|-g?*) return 0 ;;
                -*)
                    candidates=(-h -k -f -x -c -r -F -w -g -u --help --kernel --format
                        --hex --cjk --raw --force --cols --group --upper --inspect --no-report --allow-mmio)
                    ;;
            esac
        fi
    fi

    case "$argument" in
        f|format) candidates=(hex raw cjk utf8) ;;
        '')
            if [ "$operands" = 0 ] && [[ "$fragment" != -* ]]; then
                if [ "$kernel" = 0 ]; then
                    for word in /proc/[0-9]*/; do
                        [ -d "$word" ] || continue
                        candidate=${word%/}
                        candidates+=("${candidate##*/}")
                    done
                elif [ -z "$fragment" ]; then
                    candidates=(_text memblock swapper_pg_dir)
                elif [[ "$fragment" != 0[xX]* ]] && [ -r /proc/kallsyms ]; then
                    awk -v prefix="$fragment" 'index($3, prefix) == 1 && !seen[$3]++ { print $3 }' /proc/kallsyms
                    return
                fi
            fi
            ;;
    esac

    for candidate in "${candidates[@]}"; do
        if [[ "$candidate" = "$fragment"* ]]; then
            printf '%s%s\n' "$candidate_prefix" "$candidate"
        fi
    done
}

if [ -n "${ZSH_VERSION-}" ]; then
    if ! type compdef >/dev/null 2>&1; then
        autoload -Uz compinit
        compinit -D
    fi

    # The Zsh completion widget supplies words, CURRENT and PREFIX.
    # shellcheck disable=SC2154
    _project_zsh_completion()
    {
        local launcher=${words[1]##*/} directory fragment=$PREFIX
        if [ "$launcher" = make ]; then
            local index
            local -a prior=()
            for ((index = 2; index < CURRENT; index++)); do
                prior+=("${words[index]}")
            done
            directory=$(_project_completion_make_dir "${prior[@]}") || { _make; return; }
        else
            directory=$(_project_completion_build_dir "${words[1]}") || { _files; return; }
        fi
        if [[ "$fragment" = *=* ]] && _project_completion_path_option "${fragment%%=*}"; then
            compset -P '*='
            _files
            return
        fi
        local candidate
        local -a candidates
        while IFS= read -r candidate; do
            candidates+=("$candidate")
        done < <(_project_completion_candidates "$launcher" "$directory" "$fragment")
        compadd -- "${candidates[@]}"
    }
    if [ -f "$_project_completion_root/build.cmake" ]; then
        compdef _project_zsh_completion build.sh ./build.sh
    else
        compdef _project_zsh_completion make
    fi

    _pagewalkerctl_zsh_completion()
    {
        emulate -L zsh
        local candidate index
        local -a prior=() candidates=()
        for ((index = 2; index < CURRENT; index++)); do
            prior+=("${words[index]}")
        done
        while IFS= read -r candidate; do
            candidates+=("$candidate")
        done < <(_pagewalkerctl_completion_candidates "$PREFIX" "${prior[@]}")
        compadd -- "${candidates[@]}"
    }
    compdef _pagewalkerctl_zsh_completion pagewalkerctl
else
    _project_bash_completion()
    {
        local launcher=${1##*/} fragment=$2 directory equals_prefix='' key=''
        COMPREPLY=()
        if [ "$launcher" = make ]; then
            directory=$(_project_completion_make_dir "${COMP_WORDS[@]:1:COMP_CWORD-1}") ||
                { if declare -F _make >/dev/null; then _make "$@"; fi; return; }
        else
            directory=$(_project_completion_build_dir "$1") || return
        fi

        if [ "$fragment" = = ] && (( COMP_CWORD >= 2 )); then
            equals_prefix=${COMP_WORDS[COMP_CWORD-1]}
        elif (( COMP_CWORD >= 3 )) && [ "${COMP_WORDS[COMP_CWORD-1]}" = = ]; then
            equals_prefix=${COMP_WORDS[COMP_CWORD-2]}=
        fi
        fragment=$equals_prefix$fragment
        key=${fragment%%=*}
        local candidate
        if [[ "$fragment" = *=* ]] && _project_completion_path_option "$key"; then
            while IFS= read -r candidate; do
                candidate=$key=$candidate
                COMPREPLY+=("${candidate#"$equals_prefix"}")
            done < <(compgen -f -- "${fragment#*=}")
            compopt -o filenames 2>/dev/null || :
        else
            while IFS= read -r candidate; do
                COMPREPLY+=("${candidate#"$equals_prefix"}")
            done < <(_project_completion_candidates "$launcher" "$directory" "$fragment")
            if (( ${#COMPREPLY[@]} == 1 )) && [[ "${COMPREPLY[0]}" = *= ]]; then
                compopt -o nospace 2>/dev/null || :
            fi
        fi
    }
    if [ -f "$_project_completion_root/build.cmake" ]; then
        complete -o default -F _project_bash_completion build.sh ./build.sh
    else
        complete -o default -F _project_bash_completion make
    fi

    _pagewalkerctl_bash_completion()
    {
        local fragment=$2 count=$((COMP_CWORD - 1)) equals_prefix='' candidate
        COMPREPLY=()
        if [ "$fragment" = = ] && (( count >= 1 )); then
            equals_prefix=${COMP_WORDS[count]}
            count=$((count - 1))
        elif (( count >= 2 )) && [ "${COMP_WORDS[count]}" = = ]; then
            equals_prefix=${COMP_WORDS[count - 1]}=
            count=$((count - 2))
        fi
        while IFS= read -r candidate; do
            COMPREPLY+=("${candidate#"$equals_prefix"}")
        done < <(_pagewalkerctl_completion_candidates "$equals_prefix$fragment" "${COMP_WORDS[@]:1:count}")
    }
    complete -F _pagewalkerctl_bash_completion pagewalkerctl
fi
if command -v register-python-argcomplete >/dev/null 2>&1; then
    _project_completion_shell=bash
    if [ -n "${ZSH_VERSION-}" ]; then
        _project_completion_shell=zsh
    fi
    for _project_cli in runtime.py tools.py; do
        if [ -x "$_project_completion_root/scripts/$_project_cli" ]; then
            eval "$(register-python-argcomplete --shell "$_project_completion_shell" "./scripts/$_project_cli")"
        fi
    done
    unset _project_cli _project_completion_shell
fi
unset _project_completion_root
