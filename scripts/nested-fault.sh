# CPU の例外記録から対象ページとアクセス種別を照合する。
nested_page_fault() {
    local record=$1 access=$2 page=$3
    local pattern='exit=(0x[0-9a-f]+) address=(0x[0-9a-f]+) info=(0x[0-9a-f]+)$'
    [[ $record =~ $pattern ]] || return 1
    local reason=${BASH_REMATCH[1]} address=${BASH_REMATCH[2]} info=${BASH_REMATCH[3]}
    (( (address & ~0xfff) == page )) || return 1
    case $reason:$access in
        # AMD APM 第2巻。保護違反と書き込み・命令取得を区別する。
        0x400:write)    (( (info & 0x13) == 0x03 )) ;;
        0x400:execute)  (( (info & 0x13) == 0x11 )) ;;
        # Intel SDM 第3C巻。EPT 違反時のアクセス種別を確認する。
        0x30:write)     (( (info & 0x06) == 0x02 )) ;;
        0x30:execute)   (( (info & 0x06) == 0x04 )) ;;
        *) return 1 ;;
    esac
}
