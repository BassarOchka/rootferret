import idle from "./ferret-ai-idle.png";
import think from "./ferret-ai-think.png";
import write from "./ferret-ai-write.png";
import dig from "./ferret-dig.png";
import sleep from "./ferret-sleep.png";

// Strips of 64 px wide frames, ten a second, drawn at twice their size.
const KINDS = { dig, sleep, idle, think, write };

/** Decoration only: the text beside it says the same. */
export function Ferret({ kind }: { kind: keyof typeof KINDS }) {
  const { src, width, height } = KINDS[kind];
  const frames = width / 64;
  return (
    <span aria-hidden className="ferret" style={{
      height: height * 2, backgroundImage: `url(${src})`, backgroundSize: `${width * 2}px ${height * 2}px`,
      "--end": `${-width * 2}px`, animationDuration: `${frames / 10}s`, animationTimingFunction: `steps(${frames})`,
    } as React.CSSProperties} />
  );
}
