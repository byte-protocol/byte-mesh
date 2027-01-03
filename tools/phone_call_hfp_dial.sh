#!/bin/bash
# phone_call_hfp_dial.sh NUMBER [BUDGET_S] [BT-ADDRESS]   Laptop as the hands-free unit of Phone A: DIAL a call (only
# after the owner's yes to exactly this number), audio via pw-cat only on the bluez node (never the laptop's speaker/microphone),
# BYTE caller side (tools/phone_call_test.py caller: chat, .byte page, internet page via the other side's gateway),
# then hang up. Counterpart to phone_call_hfp_answer.sh (answering). If PipeWire cannot dial, the owner dials on the phone
# themselves; the script then waits for the established call.
N=${1:?number}; S=${2:-300}; BT=${3:-AA:BB:CC:00:00:06}
D=~/byte-5be1; L=$D/waehlen.log
T=org.pipewire.Telephony
log() { echo "$(date '+%F %T') $*" | tee -a $L; }
calls() { busctl --user call $T /org/pipewire/Telephony/ag1 org.ofono.VoiceCallManager GetCalls 2>/dev/null; }
# 1. Bluetooth-Freisprechen zum Handy (gekoppelt muss es schon sein; Kopplung macht the owner am Handy)
bluetoothctl connect $BT 2>&1 | tail -1 | tee -a $L
for i in $(seq 1 15); do busctl --user tree $T 2>/dev/null | grep -q ag1 && break; sleep 1; done
busctl --user tree $T 2>/dev/null | grep -q ag1 || { log "no hands-free gateway (ag1): phone not connected via HFP"; exit 1; }
# 2. dial (PipeWire telephony, ofono API); if that fails, the owner dials on the phone
if busctl --user call $T /org/pipewire/Telephony/ag1 org.ofono.VoiceCallManager Dial ss "$N" "" 2>&1 | tee -a $L | grep -q "^o "; then
  log "dialled: $N"
else
  log "PipeWire cannot dial: please dial $N on the phone (waiting 90 s)"
fi
C=""; for i in $(seq 1 90); do
  out=$(calls); C=$(echo "$out" | grep -oE '"/org/pipewire/Telephony/ag1/call[0-9]+"' | head -1 | tr -d '"')
  [ -n "$C" ] && echo "$out" | grep -q '"active"' && break
  C=""; sleep 1
done
[ -z "$C" ] && { log "no established call"; busctl --user call $T /org/pipewire/Telephony/ag1 org.ofono.VoiceCallManager HangupAll 2>/dev/null; exit 1; }
log "call $C established"
# 3. wait for HFP audio nodes (SCO)
SRC=""; SNK=""; for i in $(seq 1 20); do
  SRC=$(pw-cli ls Node 2>/dev/null | grep -oE 'node.name = "bluez_input\.[^"]+"' | head -1 | cut -d'"' -f2)
  SNK=$(pw-cli ls Node 2>/dev/null | grep -oE 'node.name = "bluez_output\.[^"]+"' | head -1 | cut -d'"' -f2)
  [ -n "$SRC" ] && [ -n "$SNK" ] && break; sleep 1
done
log "nodes: source '$SRC' sink '$SNK'"
[ -z "$SRC" ] || [ -z "$SNK" ] && { log "no HFP nodes, hanging up"; busctl --user call $T /org/pipewire/Telephony/ag1 org.ofono.VoiceCallManager HangupAll; exit 1; }
rm -f $D/rx.fifo $D/tx.fifo; mkfifo $D/rx.fifo $D/tx.fifo
P='{ node.dont-fallback = true node.dont-reconnect = true node.dont-move = true }'
pw-cat --record --target "$SRC" -P "$P" --rate 8000 --channels 1 --format s16 - > $D/rx.fifo 2>>$L & R=$!
pw-cat --playback --target "$SNK" -P "$P" --rate 8000 --channels 1 --format s16 - < $D/tx.fifo 2>>$L & Q=$!
( cd $D && timeout $((S + 30)) python3 tools/phone_call_test.py caller --rx $D/rx.fifo --tx $D/tx.fifo --budget $S \
    --out $D/ergebnis_anrufer.json > $D/anrufer.log 2>&1 ) & PY=$!
sleep 3; pw-link -l 2>/dev/null | grep -B1 -A1 -E 'pw-cat|bluez' | tee -a $L
wait $PY; log "Test fertig"
kill $R $Q 2>/dev/null
busctl --user call $T /org/pipewire/Telephony/ag1 org.ofono.VoiceCallManager HangupAll 2>/dev/null
bluetoothctl disconnect $BT >/dev/null 2>&1
log "aufgelegt, Bluetooth getrennt"
