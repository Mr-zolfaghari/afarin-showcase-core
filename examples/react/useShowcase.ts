/** Independent React binding for the headless core — bring your own components/styles. */
import { useEffect, useMemo, useSyncExternalStore } from 'react';
import { HttpShowcaseApiClient, ShowcaseStore, type ShowcaseState } from '../../src/index.js';

export function createShowcaseStore(baseUrl = '') {
  return new ShowcaseStore(new HttpShowcaseApiClient(baseUrl));
}

export function useShowcase(store: ShowcaseStore): ShowcaseState {
  const subscribe = useMemo(() => (cb: () => void) => store.subscribe(() => cb()), [store]);
  const state = useSyncExternalStore(subscribe, () => store.getState(), () => store.getState());
  useEffect(() => { store.loadAll(); }, [store]);
  return state;
}
