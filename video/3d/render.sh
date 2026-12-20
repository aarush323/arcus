#!/bin/bash
# Requires macOS, a Metal GPU, swiftc and ffmpeg with libx264.
set -euo pipefail
out=${1:-/tmp/arcus-film/3d}
mkdir -p "$out"
out=$(cd "$out" && pwd)
cd "$(dirname "$0")"
swiftc -O render.swift -o "$out/render"

guards=(aegis rook kestrel ronin iris arcus)
guard_source() {
    local index=$1 mode=${2:-} motors=false
    model="$out/${guards[$index]}.metal"
    if [[ $mode == motors || ($mode == film && ${guards[$index]} == arcus) ]]; then
        motors=true
    fi
    {
        echo "#define GUARD $index"
        if [[ $mode == film ]]; then echo '#define ARCUS_FILM 1'; fi
        if [[ $motors == true ]]; then echo '#define MOTORS 1'; fi
        cat guard.metal visor.metal crest.metal
        if [[ $motors == true ]]; then
            cat shift.metal
            case "$index" in
                0|1) cat ground.metal ;;
                2|3) cat air.metal ;;
                4|5) cat lift.metal ;;
            esac
        fi
    } > "$model"
}
# Keep the early presenter designs selectable for previous cuts.
select_face() {
    local index
    for index in "${!guards[@]}"; do
        if [[ $1 == "${guards[$index]}" ]]; then guard_source "$index" film; return; fi
    done
    case "$1" in
        classic) model=robot.metal; return ;;
        pip) id=1 ;;
        echo) id=2 ;;
        mochi) id=3 ;;
        *) echo "Unknown ARCUS_FACE. Use classic, pip, echo, mochi or one of ${guards[*]}." >&2; exit 1 ;;
    esac
    model="$out/$1.metal"
    { echo "#define ARCUS_FACE $id"; cat presenter.metal; } > "$model"
}
shot() {
    local shader=$1 first=$2 frames=$3 name=$4 scale=${5:-2}
    local width=$((1920 * scale)) height=$((1080 * scale))
    "$out/render" "$shader" "$width" "$height" "$first" "$frames" |
        ffmpeg -y -loglevel error -f rawvideo -s:v "${width}x${height}" -pixel_format rgba -framerate 30 -i - \
            -an -vf 'scale=1920:1080:flags=lanczos:out_color_matrix=bt709,format=yuv420p' \
            -c:v libx264 -preset fast -crf 13 -colorspace bt709 -color_primaries bt709 -color_trc bt709 \
            -movflags +faststart "$out/$name.mp4"
}
presenter() {
    local face=${ARCUS_FACE:-arcus}
    select_face "$face"
    shot "$model" 0 180 intro
    shot "$model" 180 150 outro
    printf '%s\n' "$face" > "$out/face.txt"
}
case "${2:-all}" in
    robot) presenter ;;
    gate)  shot gate.metal 0 210 gate ;;
    cpu)   shot cpu.metal 0 210 cpu ;;
    all)   presenter; shot gate.metal 0 210 gate ;;
    guards|motors)
        frames=120
        if [[ $2 == motors ]]; then frames=150; fi
        for i in "${!guards[@]}"; do
            guard_source "$i" "$2"
            echo "Rendering ${guards[$i]}"
            "$out/render" "$model" 1600 1600 0 "$frames" |
                ffmpeg -y -loglevel error -f rawvideo -s:v 1600x1600 -pixel_format rgba -framerate 30 -i - \
                    -an -vf 'scale=960:960:flags=lanczos:out_color_matrix=bt709,format=yuv420p' \
                    -c:v libx264 -preset fast -crf 12 -colorspace bt709 -color_primaries bt709 -color_trc bt709 \
                    -movflags +faststart "$out/${guards[$i]}.mp4"
        done
        ;;
    cast)
        for face in pip echo mochi; do
            select_face "$face"
            shot "$model" 0 330 "$face" 1
        done
        ;;
    *) echo "Usage: bash render.sh OUTPUT_DIR [robot|gate|cpu|all|cast|guards|motors]" >&2; exit 1 ;;
esac
