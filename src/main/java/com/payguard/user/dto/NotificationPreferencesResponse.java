package com.payguard.user.dto;

import java.util.ArrayList;
import java.util.List;

public record NotificationPreferencesResponse(boolean enabled, List<String> channels) {

    public static NotificationPreferencesResponse fromMerchantFlags(boolean email, boolean sms) {
        List<String> channels = new ArrayList<>();
        if (email) {
            channels.add("EMAIL");
        }
        if (sms) {
            channels.add("SMS");
        }
        if (channels.isEmpty()) {
            channels.add("LOG");
        }
        return new NotificationPreferencesResponse(email || sms, channels);
    }
}
