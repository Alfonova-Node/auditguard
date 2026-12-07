#!/bin/bash
# Assemble AuditGuard demo video from key stills (Ken Burns zoompan)
set -e
FF=/root/.hermes/tools/ffmpeg-9.0.1-linux-x64/bin/ffmpeg
STILLS=/root/.hermes/cache/browser-use/workspace/20261206_184702_42457acb/stills
OUT=/root/auditguard/frontend/demo.mp4
SEGDIR=$(mktemp -d)

# name:duration pair list
ORDER=(
  "s00_hero.png:4.5"
  "s01_registry_empty.png:2.5"
  "s02_typing12.png:1.2"
  "s03_typing26.png:1.2"
  "s04_typing42.png:1.2"
  "s05_verdict_flagged.png:4.5"
  "s06_cleared.png:1.0"
  "s07_typing_clean20.png:1.2"
  "s08_typing_clean42.png:1.2"
  "s09_verdict_clean.png:4.0"
  "s10_feed_top.png:4.5"
  "s11_feed_scrolled.png:4.0"
)

i=0
for item in "${ORDER[@]}"; do
  img="${item%%:*}"; dur="${item##*:}"
  frames=$(python3 -c "print(int(round($dur*25)))")
  "$FF" -y -loglevel error -i "$STILLS/$img" \
    -vf "scale=2560:1440,zoompan=z='min(1+0.0009*on,1.09)':x='iw/2-(iw/zoom/2)':y='ih/2-(ih/zoom/2)':d=$frames:s=1280x720:fps=25,format=yuv420p" \
    -frames:v "$frames" "$SEGDIR/seg$(printf %02d $i).mp4"
  i=$((i+1))
done

# concat
LIST="$SEGDIR/list.txt"; : > "$LIST"
for f in "$SEGDIR"/seg*.mp4; do echo "file '$f'" >> "$LIST"; done
"$FF" -y -loglevel error -f concat -safe 0 -i "$LIST" \
  -c:v libx264 -preset medium -crf 21 -pix_fmt yuv420p -movflags +faststart "$OUT"
rm -rf "$SEGDIR"
ls -la "$OUT"
