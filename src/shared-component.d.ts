/**
 * The shared Challenge component calls fetch(url, { signal }) with a signal that may be undefined.
 * Browsers read that as "no signal", but the DOM types refuse it under exactOptionalPropertyTypes.
 * This overload allows exactly that call, so the strict option can stay on for the whole lab.
 */
declare function fetch(input: string, init: { signal: AbortSignal | undefined }): Promise<Response>
