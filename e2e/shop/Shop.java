package org.example.shop;

import android.app.Activity;
import android.credentials.CreateCredentialException;
import android.credentials.CreateCredentialRequest;
import android.credentials.CreateCredentialResponse;
import android.credentials.CredentialManager;
import android.os.Bundle;
import android.os.OutcomeReceiver;
import android.text.InputType;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;

/** Form to log in to a shop, and button that asks for a passkey as a browser does for a website. */
public class Shop extends Activity implements OutcomeReceiver<CreateCredentialResponse, CreateCredentialException> {
    // names by which androidx.credentials, part of every app that does this, hands request on
    private static final String TYPE = "androidx.credentials.TYPE_PUBLIC_KEY_CREDENTIAL", KEY = "androidx.credentials.BUNDLE_KEY_";
    private static final String REQUEST = """
        {"rp": {"id": "shop.example.com", "name": "Shop"}, "user": {"id": "am9l", "name": "joe", "displayName": "Joe"},
        "challenge": "AAECAwQFBgcICQoLDA0ODw", "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
        "authenticatorSelection": {"residentKey": "required", "userVerification": "discouraged"}}""";
    private LinearLayout all;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        all = new LinearLayout(this);
        all.setOrientation(LinearLayout.VERTICAL);
        all.setPadding(0, 300, 0, 0);
        setContentView(all);
        field("username", InputType.TYPE_CLASS_TEXT);
        field("password", InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        // Android offers to save a form once it is gone
        button("Log in", this::finish);
        button("Create passkey", this::createPasskey);
    }

    private void field(String name, int type) {
        EditText field = new EditText(this);
        field.setInputType(type);
        field.setAutofillHints(name);
        field.setContentDescription(name);
        all.addView(field);
    }

    private void button(String name, Runnable work) {
        Button button = new Button(this);
        button.setAllCaps(false);
        button.setText(name);
        button.setOnClickListener(view -> work.run());
        all.addView(button);
    }

    private void createPasskey() {
        Bundle who = new Bundle(), data = new Bundle();
        who.putString(KEY + "USER_ID", "joe");
        data.putBundle(KEY + "REQUEST_DISPLAY_INFO", who);
        data.putString(KEY + "SUBTYPE", "androidx.credentials.BUNDLE_VALUE_SUBTYPE_CREATE_PUBLIC_KEY_CREDENTIAL_REQUEST");
        data.putString(KEY + "REQUEST_JSON", REQUEST);
        data.putByteArray(KEY + "CLIENT_DATA_HASH", new byte[32]);
        CreateCredentialRequest request = new CreateCredentialRequest.Builder(TYPE, data, data).setOrigin("https://shop.example.com").build();
        getSystemService(CredentialManager.class).createCredential(this, request, null, getMainExecutor(), this);
    }

    @Override
    public void onResult(CreateCredentialResponse made) {
        button("Passkey created", this::finish);
    }

    @Override
    public void onError(CreateCredentialException e) {
        button(e.getType() + " " + e.getMessage(), this::finish);
    }
}
