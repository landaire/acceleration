// Runs offloaded work in a second instance of the app's wasm module. The page sends the URL of its
// own JS glue and its compiled module, so jobs run the same build as the page even after a new
// deploy; the module's start function sees no window and returns without starting the UI.
let ready = null;
let bindings = null;

self.onmessage = async (event) => {
	if (event.data.module) {
		ready = import(event.data.glue)
			.then(async (glue) => {
				await glue.default({ module_or_path: event.data.module });
				bindings = glue;
			})
			.then(
				() => self.postMessage({ ready: true }),
				(error) => self.postMessage({ startError: String(error) }),
			);
		return;
	}

	const { id, trampoline, work, input } = event.data;
	try {
		await ready;
		const output = bindings.run_offloaded(trampoline, work, input);
		self.postMessage({ id, output }, [output.buffer]);
	} catch (error) {
		let message = String(error);
		try {
			message = bindings.take_panic_message() ?? message;
		} catch {
			// The instance may be unusable after a trap; keep the original error.
		}
		self.postMessage({ id, error: message });
	}
};
