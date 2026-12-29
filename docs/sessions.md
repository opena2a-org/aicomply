# Session-scoped use (optional)

For long-lived agents that want fleet-anomaly thresholds and supply-chain hard-block intelligence from the OpenA2A Registry:

```typescript
import { ClassificationSession } from '@opena2a/aicomply';

const session = await ClassificationSession.create({
  // The packages to fetch the fleet anomaly signal for, each with its Registry type.
  sourcePackages: [{ name: 'my-agent-name', type: 'mcp_server' }],
});

const result = await session.comply({
  content: agentInput,
  sourcePackage: 'my-agent-name',
});
```

The cache warms once on `create()`: it fetches the supply-chain alert list, the fleet index, and the fleet anomaly signal of each package in `sourcePackages`, one request per package with its name and type in the query. Each package listed in `sourcePackages` or added with `addSourcePackages()` has its supply-chain alerts read by name and type when the cache warms. A package may be listed once; names are compared without case. A misspelled option key is rejected with a `TypeError` before any request is made, so a package you list or a Guard address you set is not dropped without a word: `ClassificationSession.create({ sourcePackage: [...] })` rejects with `ClassificationSession.create: options has no option 'sourcePackage'; did you mean 'sourcePackages'?`. The options are `baseUrl`, `cacheTtlMs`, `timeoutMs`, `sourcePackages` and `guardOptions`, and a key counts as misspelled as it does for `comply()`, described in [verdicts](verdicts.md); any other key is ignored. The options can be left out, but a value that is not an options object, such as `null`, a string, a number or an array, is rejected with a `TypeError` too: `ClassificationSession.create(null)` rejects with `ClassificationSession.create: options must be an object like { sourcePackages: [{ name, type }] }, got null`. Subsequent `comply()` calls make no Registry request (contract AC-005 in [SECURITY.md](../SECURITY.md)). `session.comply()` takes the arguments `comply()` takes, a bare string included: `session.comply('text')`. `guardOptions` passed on either argument is used in place of the session's, and so is a `registryCache` passed on the first; a `registryCache` on the second argument is not used, and the session's cache is looked up instead. Each call still makes the Guard request described in [What the Guard attempt sends](semantic-guard.md#what-the-guard-attempt-sends) unless you pass `useGuard: false`.

A package first seen after `create()` is added with `session.addSourcePackages()`, which takes a list of the same form. It requests the fleet anomaly signal of each package that is not listed yet, one request per package as above, and resolves once each request has been answered or has failed. From then on the package is listed, and a refresh started by `session.refreshCache()` requests it too. A package listed already is not requested again, and a name listed already with another type is rejected with a `TypeError`. `comply()` makes no Registry request, so add a package before you classify its input:

```typescript
await session.addSourcePackages([{ name: 'other-agent', type: 'ai_tool' }]);

const later = await session.comply({
  content: agentInput,
  sourcePackage: 'other-agent',
});
```

A cache from `warmRegistryCache()` has the same `addSourcePackages()` method. `warmRegistryCache()` takes `baseUrl`, `cacheTtlMs`, `timeoutMs` and `sourcePackages`, or no argument, and rejects a value that is not an options object as `create()` does: `warmRegistryCache(null)` rejects with `warmRegistryCache: options must be an object like { sourcePackages: [{ name, type }] }, got null`.

`result.registrySignals.status` says what the Registry had for the package: `hit`, `miss` (not in the index), `partial` (no alert for the package on a supply-chain alert page that is not complete for it, or a fleet signal for it before any alert page has loaded; `result.registrySignals.supplyChainPage` says why) or `error` (the index did not load, for example because the Registry was unreachable). A package with an alert in the loaded supply-chain alert list is a `hit` and gets `DENY`, also when the fleet index did not load. The production Registry refuses the fleet index request, which names no package, and answers the request that names a package and its type (checked 2026-10-18). Against it, only a listed package, one in `sourcePackages` or added with `addSourcePackages()`, can have a fleet signal: it has one when the Registry reports fleet events for it, and the fleet anomaly threshold then applies. Its supply-chain alert page is not complete: the page's `total` is above the alerts it carries (checked 2026-10-26). So against it, a package that is not listed is `partial` when that page holds no alert for its name. Each package listed in `sourcePackages` or added with `addSourcePackages()` has its supply-chain alerts read by name and type when the cache warms, and read once more with the name lower-cased when that differs, and `comply()` still sends no Registry request. An alert on an answer whose `population` names the package, or on the unfiltered alert page for its name and type, makes the package a `hit` and gets `DENY`, and so does one on that page for its name with another type while the cache does not hold an answer, complete for the package, to each of those requests. Without such an alert, once the cache holds an answer, complete for it, to each of those requests, the package is a `hit` with no alerts when it has a fleet signal, a status `onRegistryUnknown` does not act on, and otherwise a `miss`, or an `error` while neither the fleet index nor a fleet answer for it has loaded; while the cache holds an answer that is not complete for it, the package is `partial`, with that answer's reason in `result.registrySignals.supplyChainPage`; otherwise the unfiltered page decides, as it does for a package that is not listed. A `miss`, a `partial` or an `error` leaves the verdict as the classifiers set it, except that on `partial` a fleet signal the package has still applies the fleet anomaly threshold. To fail closed, pass `onRegistryUnknown`:

```typescript
const result = await session.comply({
  content: agentInput,
  sourcePackage: 'my-agent-name',
  onRegistryUnknown: 'deny', // or 'violation'
});
```

Either value appends a `REGISTRY_UNKNOWN` violation (contract AC-002). The lookup runs for empty content as well, and a [policy pack](policy-packs.md) is applied to what it finds; an empty `sourcePackage` counts as an `error`.
