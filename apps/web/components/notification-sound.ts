// Local synthesized chime: no media downloads or browser notification permission.
let audio: AudioContext | undefined;
export async function playRunSound(fromGesture = false, silent = false) {
  try {
    if (!audio && fromGesture && typeof AudioContext !== 'undefined')
      audio = new AudioContext();
    if (!audio) return;
    if (audio.state === 'suspended' && fromGesture) await audio.resume();
    if (audio.state !== 'running' || silent) return;
    const start = audio.currentTime;
    for (const [offset, frequency] of [
      [0, 660],
      [0.12, 880],
    ]) {
      const tone = audio.createOscillator(),
        gain = audio.createGain();
      tone.type = 'sine';
      tone.frequency.value = frequency!;
      gain.gain.setValueAtTime(0, start + offset!);
      gain.gain.linearRampToValueAtTime(0.035, start + offset! + 0.015);
      gain.gain.exponentialRampToValueAtTime(0.0001, start + offset! + 0.16);
      tone.connect(gain);
      gain.connect(audio.destination);
      tone.start(start + offset!);
      tone.stop(start + offset! + 0.18);
      tone.onended = () => {
        tone.disconnect();
        gain.disconnect();
      };
    }
  } catch {
    /* Unsupported or blocked audio must never interrupt a scan. */
  }
}
