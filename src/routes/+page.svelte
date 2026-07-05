<script lang="ts">
	import { onMount } from 'svelte';
	import { deriveKeys } from '$lib/crypto';
	import { RoomState } from '$lib/room.svelte';
	import Slot from '$lib/components/Slot.svelte';
	import { SLOT_COUNT } from '$lib/protocol';
	import Link from '~icons/lucide/link';
	import Check from '~icons/lucide/check';

	let room = $state<RoomState | null>(null);
	let initError = $state<string | null>(null);
	let linkCopied = $state(false);

	let currentSecret = '';
	let generation = 0;

	/**
	 * (Re-)enter the room named by the URL fragment, minting a fresh secret when there is none.
	 * Runs on mount and on every hashchange (address-bar edits, back/forward across rooms), so
	 * the visible room always matches the URL.
	 */
	async function enterRoom() {
		let secret = location.hash.slice(1);
		if (secret && secret === currentSecret) return;
		const gen = ++generation;
		room?.stop();
		room = null;
		try {
			if (!secret) {
				// THE single most security-critical line: S must come from a CSPRNG.
				// crypto.randomUUID() is 122 bits of CSPRNG entropy; every guarantee rests on this.
				secret = crypto.randomUUID();
				// Raw history API on purpose: SvelteKit's replaceState throws before the router has
				// initialized and does not track fragment-only URL changes anyway. Passing
				// history.state through (instead of null) preserves the router's own bookkeeping.
				history.replaceState(history.state, '', `#${secret}`);
			}
			currentSecret = secret;
			const keys = await deriveKeys(secret);
			if (gen !== generation) return; // superseded by another hash change mid-derivation
			const next = new RoomState(keys);
			next.start();
			room = next;
		} catch {
			initError = 'Could not initialize this room. A secure context (HTTPS) is required.';
		}
	}

	onMount(() => {
		void enterRoom();
		window.addEventListener('hashchange', enterRoom);
		return () => {
			window.removeEventListener('hashchange', enterRoom);
			room?.stop();
		};
	});

	async function copyLink() {
		await navigator.clipboard.writeText(location.href);
		linkCopied = true;
		setTimeout(() => (linkCopied = false), 1500);
	}
</script>

<svelte:head>
	<title>Paste Slots</title>
	<meta name="description" content="An end-to-end encrypted cross-device pasteboard." />
</svelte:head>

<main class="mx-auto max-w-3xl px-4 py-8">
	{#if initError}
		<p class="rounded-lg bg-red-50 p-4 text-sm text-red-700">{initError}</p>
	{:else if room}
		{#if room.syncError}
			<p class="mb-4 text-xs text-amber-700">⚠ {room.syncError} — retrying…</p>
		{/if}

		<div class="grid grid-cols-2 gap-4">
			{#each { length: SLOT_COUNT }, index (index)}
				<Slot {room} {index} />
			{/each}
		</div>

		<div class="mt-6 flex flex-wrap items-center gap-3 rounded-lg bg-amber-50 p-3">
			<button
				type="button"
				onclick={copyLink}
				class="flex items-center gap-1.5 rounded-lg bg-gray-900 px-3 py-1.5 text-sm font-medium text-white hover:bg-gray-700"
			>
				{#if linkCopied}<Check />{:else}<Link />{/if}
				{linkCopied ? 'Link copied!' : 'Copy room link'}
			</button>
			<p class="text-xs text-amber-800">Anyone with this link can read &amp; write.</p>
		</div>
	{:else}
		<p class="text-sm text-gray-400">Initializing…</p>
	{/if}
</main>
