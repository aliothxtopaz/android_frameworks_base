package com.google.android.systemui.smartspace;

import android.app.smartspace.SmartspaceTarget;
import android.app.smartspace.SmartspaceTargetEvent;
import android.content.Context;
import android.os.Debug;
import android.util.Log;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import com.android.systemui.bcsmartspace.R;
import com.android.systemui.plugins.BcSmartspaceDataPlugin;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;

public final class BcSmartspaceDataProvider implements BcSmartspaceDataPlugin {
    public static final boolean DEBUG = Log.isLoggable("BcSmartspaceDataPlugin", 3);
    public final HashSet<BcSmartspaceDataPlugin.SmartspaceTargetListener> mSmartspaceTargetListeners = new HashSet<>();
    public final ArrayList<SmartspaceTarget> mSmartspaceTargets = new ArrayList<>();
    private final ArrayList<SmartspaceTarget> mSessionTargets = new ArrayList<>();
    private final OmniJawsWeatherSource mWeatherSource;
    public HashSet<View> mViews = new HashSet<>();
    public HashSet<View.OnAttachStateChangeListener> mAttachListeners = new HashSet<>();
    public BcSmartspaceDataPlugin.SmartspaceEventNotifier mEventNotifier = null;
    public View.OnAttachStateChangeListener mStateChangeListener = new View.OnAttachStateChangeListener() { // from class: com.google.android.systemui.smartspace.BcSmartspaceDataProvider.1
        @Override // android.view.View.OnAttachStateChangeListener
        public void onViewAttachedToWindow(View view) {
            BcSmartspaceDataProvider.this.mViews.add(view);
            BcSmartspaceDataProvider.this.mAttachListeners.forEach(listener -> {
                listener.onViewAttachedToWindow(view);
            });
        }

        @Override // android.view.View.OnAttachStateChangeListener
        public void onViewDetachedFromWindow(View view) {
            BcSmartspaceDataProvider.this.mViews.remove(view);
            view.removeOnAttachStateChangeListener(this);
            BcSmartspaceDataProvider.this.mAttachListeners.forEach(listener -> {
                listener.onViewDetachedFromWindow(view);
            });
        }
    };

    public BcSmartspaceDataProvider() {
        this(null);
    }

    public BcSmartspaceDataProvider(Context context) {
        if (context == null) {
            // SystemUI-core has no Context binding in this component, so resolve the
            // application lazily instead of asking Dagger for one.
            try {
                context = android.app.ActivityThread.currentApplication();
            } catch (Throwable ignored) {
            }
        }
        mWeatherSource = context == null
                ? null : new OmniJawsWeatherSource(context, this::rebuildTargets);
    }

    public void registerListener(BcSmartspaceDataPlugin.SmartspaceTargetListener listener) {
        this.mSmartspaceTargetListeners.add(listener);
        if (mWeatherSource != null) {
            mWeatherSource.refresh();
        }
        listener.onSmartspaceTargetsUpdated(this.mSmartspaceTargets);
    }

    public void unregisterListener(BcSmartspaceDataPlugin.SmartspaceTargetListener listener) {
        this.mSmartspaceTargetListeners.remove(listener);
    }

    public void registerSmartspaceEventNotifier(BcSmartspaceDataPlugin.SmartspaceEventNotifier notifier) {
        this.mEventNotifier = notifier;
    }

    public void notifySmartspaceEvent(SmartspaceTargetEvent event) {
        if (this.mEventNotifier != null) {
            this.mEventNotifier.notifySmartspaceEvent(event);
        }
    }

    public BcSmartspaceDataPlugin.SmartspaceView getView(ViewGroup parent) {
        View inflate = LayoutInflater.from(parent.getContext()).inflate(R.layout.smartspace_enhanced, parent, false);
        inflate.addOnAttachStateChangeListener(this.mStateChangeListener);
        return (BcSmartspaceDataPlugin.SmartspaceView) inflate;
    }

    public void addOnAttachStateChangeListener(View.OnAttachStateChangeListener listener) {
        this.mAttachListeners.add(listener);
        HashSet<View> hashSet = this.mViews;
        Objects.requireNonNull(listener);
        hashSet.forEach(v -> mStateChangeListener.onViewAttachedToWindow(v));
    }

    public void onTargetsAvailable(List<SmartspaceTarget> targets) {
        if (DEBUG) {
            Log.d("BcSmartspaceDataPlugin", this + " onTargetsAvailable called. Callers = " + Debug.getCallers(3));
            Log.d("BcSmartspaceDataPlugin", "    targets.size() = " + targets.size());
            Log.d("BcSmartspaceDataPlugin", "    targets = " + targets);
        }
        this.mSessionTargets.clear();
        for (SmartspaceTarget smartspaceTarget : targets) {
            if (smartspaceTarget.getFeatureType() != 15) {
                this.mSessionTargets.add(smartspaceTarget);
            }
        }
        rebuildTargets();
    }

    private void rebuildTargets() {
        final SmartspaceTarget weather = mWeatherSource == null
                ? null : mWeatherSource.getTarget();
        this.mSmartspaceTargets.clear();
        for (SmartspaceTarget smartspaceTarget : mSessionTargets) {
            if (weather != null
                    && smartspaceTarget.getFeatureType() == SmartspaceTarget.FEATURE_WEATHER) {
                continue;
            }
            this.mSmartspaceTargets.add(smartspaceTarget);
        }
        if (weather != null) {
            this.mSmartspaceTargets.add(weather);
        }
        this.mSmartspaceTargetListeners.forEach(listener -> {
            listener.onSmartspaceTargetsUpdated(this.mSmartspaceTargets);
        });
    }
}
