"use strict";

// Positions license-status tooltips on document.body so table/modal overflow
// cannot clip them. Copy stays in the server-rendered role="tooltip" node.
(function() {
    var openTip = null;
    var openBubble = null;
    var hideTimer = null;

    function findTip(node) {
        if (!node || node.nodeType !== 1 || !node.closest) return null;
        return node.closest(".status-tip");
    }

    function belongsToOpen(node) {
        if (!node) return false;
        if (openTip && openTip.contains(node)) return true;
        if (openBubble && (node === openBubble || openBubble.contains(node))) return true;
        return false;
    }

    function cancelHide() {
        if (hideTimer) {
            clearTimeout(hideTimer);
            hideTimer = null;
        }
    }

    function place(bubble, badge) {
        var gap = 8;
        var rect = badge.getBoundingClientRect();
        var width = bubble.offsetWidth;
        var height = bubble.offsetHeight;
        var top = rect.top - height - gap;
        if (top < 8) top = rect.bottom + gap;
        if (top + height > window.innerHeight - 8) {
            top = Math.max(8, window.innerHeight - height - 8);
        }
        var left = rect.left + (rect.width / 2) - (width / 2);
        var maxLeft = window.innerWidth - width - 8;
        if (left < 8) left = 8;
        if (left > maxLeft) left = Math.max(8, maxLeft);
        bubble.style.top = Math.round(top) + "px";
        bubble.style.left = Math.round(left) + "px";
    }

    function hideNow() {
        cancelHide();
        if (!openBubble) {
            openTip = null;
            return;
        }
        openBubble.classList.remove("is-open");
        openBubble.style.top = "";
        openBubble.style.left = "";
        var placeholder = openBubble._placeholder;
        if (placeholder && placeholder.parentNode) {
            placeholder.parentNode.insertBefore(openBubble, placeholder);
            placeholder.parentNode.removeChild(placeholder);
        }
        openBubble._placeholder = null;
        openBubble = null;
        openTip = null;
    }

    function tipStillEngaged() {
        if (!openTip) return false;
        var badge = openTip.querySelector(".status-badge");
        var active = document.activeElement;
        if (badge && active && (active === badge || badge.contains(active))) return true;
        if (openTip.matches(":hover")) return true;
        if (openBubble && openBubble.matches(":hover")) return true;
        return false;
    }

    function scheduleHide() {
        cancelHide();
        hideTimer = setTimeout(function() {
            // Pointer-leave and focus-leave both arm this timer. Keep the
            // explanation up while either trigger is still active.
            if (tipStillEngaged()) return;
            hideNow();
        }, 200);
    }

    function show(tip) {
        if (!tip) return;
        if (openTip === tip) {
            cancelHide();
            if (openBubble) {
                var sameBadge = tip.querySelector(".status-badge");
                if (sameBadge) place(openBubble, sameBadge);
            }
            return;
        }
        hideNow();
        var bubble = tip.querySelector(".status-tip-bubble");
        var badge = tip.querySelector(".status-badge");
        if (!bubble || !badge) return;
        var placeholder = document.createComment("status-tip");
        bubble.parentNode.insertBefore(placeholder, bubble);
        bubble._placeholder = placeholder;
        document.body.appendChild(bubble);
        bubble.classList.add("is-open");
        openTip = tip;
        openBubble = bubble;
        place(bubble, badge);
    }

    document.addEventListener("mouseover", function(e) {
        if (belongsToOpen(e.target)) {
            cancelHide();
            return;
        }
        var tip = findTip(e.target);
        if (tip) show(tip);
    });

    document.addEventListener("mouseout", function(e) {
        if (!openTip) return;
        if (!belongsToOpen(e.target)) return;
        if (belongsToOpen(e.relatedTarget)) return;
        scheduleHide();
    });

    document.addEventListener("focusin", function(e) {
        var tip = findTip(e.target);
        if (tip) show(tip);
    });

    document.addEventListener("focusout", function(e) {
        if (!openTip) return;
        if (!belongsToOpen(e.target)) return;
        if (belongsToOpen(e.relatedTarget)) return;
        scheduleHide();
    });

    document.addEventListener("keydown", function(e) {
        if (e.key !== "Escape" || !openTip) return;
        // First Escape dismisses only the tooltip and leaves focus on the
        // badge. Capture phase plus stopPropagation so a dialog handler
        // (Client Details) does not also close.
        hideNow();
        e.preventDefault();
        e.stopPropagation();
    }, true);

    document.addEventListener("pointerdown", function(e) {
        if (!openTip || belongsToOpen(e.target)) return;
        var badge = openTip.querySelector(".status-badge");
        hideNow();
        if (badge && document.activeElement === badge) badge.blur();
    });

    window.addEventListener("scroll", function() {
        if (!openTip || !openBubble) return;
        var badge = openTip.querySelector(".status-badge");
        if (badge) place(openBubble, badge);
    }, true);

    window.addEventListener("resize", function() {
        if (!openTip || !openBubble) return;
        var badge = openTip.querySelector(".status-badge");
        if (badge) place(openBubble, badge);
    });

    document.documentElement.classList.add("status-tips-ready");
})();
