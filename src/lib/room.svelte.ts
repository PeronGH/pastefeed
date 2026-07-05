/**
 * Client room state: polling sync + optimistic-CAS writes over the dumb blob-store API.
 *
 * Decrypted slot contents are kept in memory as they arrive so the Copy action can write the
 * clipboard synchronously (see clipboard.ts). All crypto happens here; the server only ever
 * sees the room address K1 and opaque ciphertext.
 */

import { browser } from '$app/environment';
import { asBytes, type Bytes } from './bytes';
import { open, seal, signRequest, type RoomKeys } from './crypto';
import {
	decodeSlot,
	encodeSlot,
	makeTombstone,
	TOMBSTONE_MIME,
	type SlotEnvelope,
	type SlotMime,
	type SlotPlaintext
} from './envelope';
import {
	EMPTY,
	EXPECTED_ETAG_HEADER,
	SIGNATURE_HEADER,
	SLOT_COUNT,
	TIMESTAMP_HEADER,
	type SlotListEntry
} from './protocol';

const NO_BODY = asBytes(new Uint8Array(0));

/** GCM additional-authenticated-data that pins a sealed blob to its slot index. */
const slotAad = (n: number): Bytes => asBytes(Uint8Array.of(n));

export type SlotStatus = 'empty' | 'loading' | 'filled' | 'error';

export interface SlotView {
	status: SlotStatus;
	/** Current server etag, or the EMPTY sentinel when absent. */
	etag: string;
	mime?: SlotMime;
	content?: Bytes;
	size?: number;
	uploaded?: string;
	/** Decoded text for text/plain and text/html (rendered as escaped text, never as HTML). */
	previewText?: string;
	/** Object URL for image/png previews. */
	imageUrl?: string;
	error?: string;
}

/** Thrown by `write` when the slot changed underneath us; the room has already resynced. */
export class SlotConflictError extends Error {
	constructor() {
		super('slot changed on the server — review the current content and try again');
		this.name = 'SlotConflictError';
	}
}

const ACTIVE_MS = 2500;
const IDLE_MS = 30_000;
/** Go idle after this long with no observed change. */
const BACKOFF_AFTER_MS = 60_000;

const decoder = new TextDecoder();

/** Slot state before the first listing arrives: contents unknown, shown as loading. */
function pendingSlot(): SlotView {
	return { status: 'loading', etag: EMPTY };
}

function emptySlot(): SlotView {
	return { status: 'empty', etag: EMPTY };
}

export class RoomState {
	readonly slots: SlotView[] = $state(Array.from({ length: SLOT_COUNT }, pendingSlot));
	/** Non-null when the last poll failed to reach the server. */
	syncError = $state<string | null>(null);

	#keys: RoomKeys;
	#started = false;
	#stopped = false;
	#lastChangeAt = 0;
	/** Resolver that cuts the polling loop's current sleep short; null while not sleeping. */
	#wake: (() => void) | null = null;
	/** The in-flight sync pass; concurrent poll requests join it instead of racing it. */
	#syncing: Promise<void> | null = null;

	constructor(keys: RoomKeys) {
		this.#keys = keys;
	}

	/** Begin polling. One-shot: a stopped room cannot be restarted — create a new RoomState. */
	start() {
		if (!browser || this.#started) return;
		this.#started = true;
		this.#lastChangeAt = Date.now();
		document.addEventListener('visibilitychange', this.#onVisibility);
		void this.#loop();
	}

	stop() {
		this.#stopped = true;
		this.#wake?.();
		if (browser) document.removeEventListener('visibilitychange', this.#onVisibility);
		for (const slot of this.slots) if (slot.imageUrl) URL.revokeObjectURL(slot.imageUrl);
	}

	#onVisibility = () => {
		if (!document.hidden) {
			this.#lastChangeAt = Date.now();
			this.#wake?.();
		}
	};

	/**
	 * The single polling loop — all timing lives here. Anything that wants an earlier pass
	 * (tab becoming visible, a CAS conflict, stop) cuts the current sleep short via #wake,
	 * so no competing timer chains can ever exist.
	 */
	async #loop() {
		while (!this.#stopped) {
			if (!document.hidden) await this.#poll();
			if (this.#stopped) return;
			const idle = document.hidden || Date.now() - this.#lastChangeAt > BACKOFF_AFTER_MS;
			await this.#sleep(idle ? IDLE_MS : ACTIVE_MS);
		}
	}

	#sleep(ms: number): Promise<void> {
		return new Promise((resolve) => {
			const timer = setTimeout(() => {
				this.#wake = null;
				resolve();
			}, ms);
			this.#wake = () => {
				this.#wake = null;
				clearTimeout(timer);
				resolve();
			};
		});
	}

	/** One sync pass; concurrent callers (the loop, a 412 resync) share the in-flight pass. */
	#poll(): Promise<void> {
		this.#syncing ??= this.#pollOnce().finally(() => (this.#syncing = null));
		return this.#syncing;
	}

	/**
	 * Fetch with a fresh per-request Ed25519 signature (and timestamp) so the server can prove the
	 * caller holds `S`. `ePrev` is the empty string for reads; for writes it is the expected etag
	 * (also used as the CAS condition) and is signed so it can't be swapped in transit.
	 */
	async #signedFetch(method: string, path: string, ePrev: string, body?: Bytes): Promise<Response> {
		const timestamp = Math.floor(Date.now() / 1000).toString();
		const sig = await signRequest(this.#keys.sk, method, path, timestamp, ePrev, body ?? NO_BODY);
		const headers: Record<string, string> = {
			[TIMESTAMP_HEADER]: timestamp,
			[SIGNATURE_HEADER]: sig
		};
		if (ePrev) headers[EXPECTED_ETAG_HEADER] = ePrev;
		if (body) headers['content-type'] = 'application/octet-stream';
		return fetch(path, { method, headers, body });
	}

	/** List the room, then GET + decrypt (in parallel) only the slots whose etag changed. */
	async #pollOnce() {
		let listing: SlotListEntry[];
		try {
			const res = await this.#signedFetch('GET', `/api/room/${this.#keys.k1}`, '');
			if (!res.ok) throw new Error(`list failed: ${res.status}`);
			listing = (await res.json()) as SlotListEntry[];
			this.syncError = null;
		} catch {
			this.syncError = 'cannot reach the server';
			return;
		}
		if (this.#stopped) return;

		let changed = false;
		const fetches: Promise<void>[] = [];
		for (let n = 0; n < SLOT_COUNT; n++) {
			const entry = listing.find((e) => e.slot === n);
			const view = this.slots[n];
			if (!entry) {
				if (view.etag !== EMPTY) {
					this.#setEmpty(n);
					changed = true;
				} else if (view.status === 'loading') {
					// First listing: the slot is now confirmed absent rather than merely unknown.
					this.slots[n] = emptySlot();
				}
			} else if (entry.etag !== view.etag) {
				changed = true;
				fetches.push(this.#fetchSlot(n, entry));
			}
		}
		await Promise.all(fetches);
		if (changed) this.#lastChangeAt = Date.now();
	}

	/**
	 * GET + decrypt one changed slot. An optimistic write can land while the GET is in flight
	 * and replace the view; `stale` detects that (the etag moved from what we started with) and
	 * drops the late result — the next poll reconciles against whatever won.
	 */
	async #fetchSlot(n: number, entry: SlotListEntry) {
		const prevEtag = this.slots[n].etag;
		const prevStatus = this.slots[n].status;
		const stale = () => this.#stopped || this.slots[n].etag !== prevEtag;
		this.slots[n].status = 'loading';

		let body: Uint8Array<ArrayBuffer>;
		try {
			const res = await this.#signedFetch('GET', `/api/room/${this.#keys.k1}/${n}`, '');
			if (res.status === 404) {
				if (!stale()) this.#setEmpty(n);
				return;
			}
			if (!res.ok) throw new Error(`get failed: ${res.status}`);
			body = new Uint8Array(await res.arrayBuffer());
		} catch {
			// Transient transport failure: restore the previous view so the next poll retries.
			if (!stale()) this.slots[n].status = prevStatus;
			return;
		}

		try {
			const envelope = decodeSlot(await open(this.#keys.k2, body, slotAad(n)));
			if (stale()) return;
			// A tombstone is a cleared slot: present (so it carries a real etag) but shown as empty.
			if (envelope.mime === TOMBSTONE_MIME) this.#setCleared(n, entry.etag);
			else this.#applyPlain(n, entry.etag, envelope, entry.size, entry.uploaded);
		} catch {
			// The blob itself won't decrypt: a visible bad slot, sticky until its etag changes.
			if (!stale()) this.#setError(n, entry.etag);
		}
	}

	/**
	 * Conditional-CAS PUT of an envelope against the slot's expected etag. Throws SlotConflictError
	 * on a 412 (after resyncing). Returns the new etag and stored size.
	 */
	async #put(n: number, envelope: SlotEnvelope): Promise<{ etag: string; size: number }> {
		const expected = this.slots[n].etag;
		const body = await seal(this.#keys.k2, encodeSlot(envelope), slotAad(n));
		const res = await this.#signedFetch('PUT', `/api/room/${this.#keys.k1}/${n}`, expected, body);

		if (res.status === 412) {
			this.#lastChangeAt = Date.now();
			this.#wake?.();
			await this.#poll();
			throw new SlotConflictError();
		}
		if (!res.ok) throw new Error(`write failed: ${res.status}`);

		const { etag } = (await res.json()) as { etag: string };
		this.#lastChangeAt = Date.now();
		return { etag, size: body.length };
	}

	/** Write content to a slot with optimistic CAS. Throws SlotConflictError on a 412. */
	async write(n: number, plain: SlotPlaintext): Promise<void> {
		const { etag, size } = await this.#put(n, plain);
		// Transient display timestamp, immediately stringified; never stored as a reactive Date.
		// eslint-disable-next-line svelte/prefer-svelte-reactivity -- see comment above
		this.#applyPlain(n, etag, plain, size, new Date().toISOString());
	}

	/**
	 * Clear a slot by writing an encrypted tombstone with optimistic CAS (R2 delete has no CAS).
	 * Throws SlotConflictError on a 412.
	 */
	async clear(n: number): Promise<void> {
		const { etag } = await this.#put(n, makeTombstone());
		this.#setCleared(n, etag);
	}

	#applyPlain(n: number, etag: string, plain: SlotPlaintext, size: number, uploaded: string) {
		const prev = this.slots[n];
		if (prev.imageUrl) URL.revokeObjectURL(prev.imageUrl);

		const next: SlotView = {
			status: 'filled',
			etag,
			mime: plain.mime,
			content: plain.content,
			size,
			uploaded
		};
		if (plain.mime === 'image/png') {
			next.imageUrl = URL.createObjectURL(new Blob([plain.content], { type: 'image/png' }));
		} else {
			next.previewText = decoder.decode(plain.content);
		}
		this.slots[n] = next;
	}

	/** Slot absent on the server: empty with the create-only sentinel etag. */
	#setEmpty(n: number) {
		const prev = this.slots[n];
		if (prev.imageUrl) URL.revokeObjectURL(prev.imageUrl);
		this.slots[n] = emptySlot();
	}

	/** Slot cleared via tombstone: shown as empty but keeps the real etag for the next CAS. */
	#setCleared(n: number, etag: string) {
		const prev = this.slots[n];
		if (prev.imageUrl) URL.revokeObjectURL(prev.imageUrl);
		this.slots[n] = { status: 'empty', etag };
	}

	#setError(n: number, etag: string) {
		const prev = this.slots[n];
		if (prev.imageUrl) URL.revokeObjectURL(prev.imageUrl);
		this.slots[n] = { status: 'error', etag, error: 'cannot decrypt this slot' };
	}
}
