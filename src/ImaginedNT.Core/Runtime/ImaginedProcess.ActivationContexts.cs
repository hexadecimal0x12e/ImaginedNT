using System.ComponentModel;

namespace ImaginedNT.Core.Runtime;

public sealed partial class ImaginedProcess
{
    private readonly object _activationGate = new();
    private readonly Dictionary<ulong, (SideBySideContext Context, int References)> _activationContexts = new();
    private readonly Dictionary<int, List<(ulong Cookie, ulong Handle)>> _activeContexts = new();
    private ulong _nextActivationHandle = 0x7000000000000000;
    private ulong _nextActivationCookie;
    private ulong _defaultActivationHandle;

    private void RegisterDefaultActivationContext()
    {
        lock (_activationGate)
        {
            if (_defaultActivationHandle != 0) ReleaseActivationContext(_defaultActivationHandle);
            _defaultActivationHandle = 0;
            if (_applicationContext?.HasManifest != true) return;
            _defaultActivationHandle = ++_nextActivationHandle;
            _activationContexts.Add(_defaultActivationHandle, (_applicationContext!, 1));
        }
    }

    internal ulong CreateActivationContext(string source, uint? resourceId, bool processDefault)
    {
        var context = SideBySideContext.Create(this, source, resourceId);
        lock (_activationGate)
        {
            if (processDefault && _defaultActivationHandle != 0) throw new Win32Exception(14011);
            var handle = ++_nextActivationHandle;
            _activationContexts.Add(handle, (context, 1));
            if (processDefault)
            {
                _applicationContext = context;
                _defaultActivationHandle = handle;
                AddRefActivationContext(handle);
            }
            return handle;
        }
    }

    internal void AddRefActivationContext(ulong handle)
    {
        if (handle == 0) return;
        lock (_activationGate)
        {
            if (!_activationContexts.TryGetValue(handle, out var context)) throw new Win32Exception(6);
            _activationContexts[handle] = (context.Context, checked(context.References + 1));
        }
    }

    internal void ReleaseActivationContext(ulong handle)
    {
        if (handle == 0) return;
        lock (_activationGate)
        {
            if (!_activationContexts.TryGetValue(handle, out var context)) throw new Win32Exception(6);
            if (context.References == 1) _activationContexts.Remove(handle);
            else _activationContexts[handle] = (context.Context, context.References - 1);
        }
    }

    internal ulong ActivateContext(int threadId, ulong handle)
    {
        lock (_activationGate)
        {
            AddRefActivationContext(handle);
            if (!_activeContexts.TryGetValue(threadId, out var stack)) _activeContexts.Add(threadId, stack = new());
            var cookie = ++_nextActivationCookie;
            stack.Add((cookie, handle));
            return cookie;
        }
    }

    internal void DeactivateContext(int threadId, ulong cookie, bool force)
    {
        lock (_activationGate)
        {
            if (!_activeContexts.TryGetValue(threadId, out var stack)) throw new Win32Exception(87);
            var index = stack.FindLastIndex(c => c.Cookie == cookie);
            if (index < 0 || !force && index != stack.Count - 1) throw new Win32Exception(87);
            for (var i = stack.Count - 1; i >= index; i--) ReleaseActivationContext(stack[i].Handle);
            stack.RemoveRange(index, stack.Count - index);
            if (stack.Count == 0) _activeContexts.Remove(threadId);
        }
    }

    internal ulong CurrentActivationContext(int threadId)
    {
        lock (_activationGate)
        {
            var handle = _activeContexts.TryGetValue(threadId, out var stack) ? stack[^1].Handle : _defaultActivationHandle;
            AddRefActivationContext(handle);
            return handle;
        }
    }

    internal ulong QueryActivationContext(int threadId, ulong handle, bool active)
    {
        lock (_activationGate)
        {
            if (active) return CurrentActivationContext(threadId);
            if (handle == 0) handle = _defaultActivationHandle;
            AddRefActivationContext(handle);
            return handle;
        }
    }

    private string? ResolveActiveSideBySideLibrary(string name)
    {
        var thread = Runtime.GetCurrentThread();
        if (thread?.Process != this) return null;
        lock (_activationGate)
            return _activeContexts.TryGetValue(thread.Id, out var stack) && stack[^1].Handle != 0
                ? _activationContexts[stack[^1].Handle].Context.Resolve(name) : null;
    }

    private void ReleaseThreadActivationContexts(int threadId)
    {
        lock (_activationGate)
            if (_activeContexts.Remove(threadId, out var stack))
                foreach (var entry in stack) ReleaseActivationContext(entry.Handle);
    }
}
