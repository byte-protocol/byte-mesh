#!/bin/bash
# phone_call_hfp_answer.sh [WARTE_S] [BUDGET_S]  Laptop: eingehenden Anruf am per HFP verbundenen Phone A annehmen, Ton per pw-cat
# (nur die bluez-Knoten, nie Lautsprecher/Mikrofon des Laptops), Modem-Test als Gegenseite + Gateway, danach auflegen.
W=${1:-120}; S=${2:-260}
D=~/byte-5be1; L=$D/abnehmen.log
T=org.pipewire.Telephony
log() { echo "$(date '+%F %T') $*" | tee -a $L; }
anruf() { busctl --user call $T /org/pipewire/Telephony/ag1 org.ofono.VoiceCallManager GetCalls 2>/dev/null; }
log "warte auf Anruf (${W} s)"
i=0; C=""
while [ $i -lt $W ]; do
  out=$(anruf)
  C=$(echo "$out" | grep -oE '"/org/pipewire/Telephony/ag1/call[0-9]+"' | head -1 | tr -d '"')
  [ -n "$C" ] && echo "$out" | grep -q '"incoming"' && break
  C=""; sleep 1; i=$((i + 1))
done
[ -z "$C" ] && { log "kein Anruf"; exit 1; }
log "Anruf $C: $(echo "$out" | grep -oE '"LineIdentification" s "[^"]*"')"
busctl --user call $T $C org.ofono.VoiceCall Answer 2>&1 | tee -a $L || busctl --user call $T $C org.pipewire.Telephony.Call1 Answer 2>&1 | tee -a $L
# wait for HFP nodes (SCO)
i=0; SRC=""; SNK=""
while [ $i -lt 20 ]; do
  SRC=$(pw-cli ls Node 2>/dev/null | grep -oE 'node.name = "bluez_input\.[^"]+"' | head -1 | cut -d'"' -f2)
  SNK=$(pw-cli ls Node 2>/dev/null | grep -oE 'node.name = "bluez_output\.[^"]+"' | head -1 | cut -d'"' -f2)
  [ -n "$SRC" ] && [ -n "$SNK" ] && break
  sleep 1; i=$((i + 1))
done
log "Knoten: Quelle '$SRC' Senke '$SNK'"
if [ -z "$SRC" ] || [ -z "$SNK" ]; then log "no HFP nodes, hanging up"; busctl --user call $T /org/pipewire/Telephony/ag1 org.ofono.VoiceCallManager HangupAll; exit 1; fi
rm -f $D/rx.fifo $D/tx.fifo; mkfifo $D/rx.fifo $D/tx.fifo
P='{ node.dont-fallback = true node.dont-reconnect = true node.dont-move = true }'
pw-cat --record --target "$SRC" -P "$P" --rate 8000 --channels 1 --format s16 - > $D/rx.fifo 2>>$L &
R=$!
pw-cat --playback --target "$SNK" -P "$P" --rate 8000 --channels 1 --format s16 - < $D/tx.fifo 2>>$L &
Q=$!
( cd $D && BYTE_GW_VIA=127.0.0.1:18999 timeout $((S + 30)) python3 tools/phone_call_test.py answerer --rx $D/rx.fifo --tx $D/tx.fifo --budget $S \
    --out $D/ergebnis_gegenseite.json > $D/gegenseite.log 2>&1 ) &
PY=$!
sleep 3
pw-link -l 2>/dev/null | grep -B1 -A1 -E 'pw-cat|bluez' | tee -a $L
wait $PY
log "Test fertig"
kill $R $Q 2>/dev/null
busctl --user call $T /org/pipewire/Telephony/ag1 org.ofono.VoiceCallManager HangupAll 2>/dev/null
log "aufgelegt"
