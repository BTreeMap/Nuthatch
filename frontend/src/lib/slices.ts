// ms between two touches.
const SLICE = 12;

// setTimeout adds 4 ms each time.
const pause = () =>
    new Promise<void>((done) => {
        const { port1, port2 } = new MessageChannel();
        port1.onmessage = () => {
            port1.close();
            done();
        };
        port2.postMessage(null);
    });

// Page stays awake. `check` throws to stop.
export async function inSlices<T, R>(all: readonly T[], work: (one: T) => Promise<R>, check: () => void): Promise<R[]> {
    const out: R[] = [];
    let since = performance.now();
    for (const one of all) {
        out.push(await work(one));
        if (performance.now() - since < SLICE) continue;
        await pause();
        check();
        since = performance.now();
    }
    return out;
}
