package org.securevault.guardian;
import android.app.Activity;
import android.os.Bundle;
import android.content.Intent;
import android.view.WindowManager;
import android.widget.*;
import android.text.InputFilter;
import android.text.InputType;
import java.text.Normalizer;
import java.util.Locale;

public final class MainActivity extends Activity {
    private EditText input;
    private TextView result;
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        LinearLayout layout=new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        int pad=(int)(getResources().getDisplayMetrics().density*20);
        layout.setPadding(pad,pad,pad,pad);
        TextView title=new TextView(this);
        title.setText("Guardian — Check this"); title.setTextSize(25);
        layout.addView(title);
        TextView help=new TextView(this); help.setText("Paste or share a suspicious message. Local rules only; no sender verification or safe verdict."); layout.addView(help);
        input=new EditText(this); input.setHint("Message to check"); input.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_FLAG_MULTI_LINE); input.setFilters(new InputFilter[]{new InputFilter.LengthFilter(4096)}); input.setSaveEnabled(false); layout.addView(input);
        Button check=new Button(this);check.setText("Review message");layout.addView(check);
        result=new TextView(this);result.setTextIsSelectable(false);result.setSaveEnabled(false);layout.addView(result);
        check.setOnClickListener(v->{String value=input.getText().toString();input.setText("");result.setText(review(value));});
        Button clear=new Button(this);clear.setText("Clear");clear.setOnClickListener(v->{input.setText("");result.setText("");});layout.addView(clear);
        ScrollView scroll=new ScrollView(this);scroll.addView(layout);setContentView(scroll);
        Intent intent=getIntent();
        if(Intent.ACTION_SEND.equals(intent.getAction()) && "text/plain".equals(intent.getType())){
            CharSequence shared=intent.getCharSequenceExtra(Intent.EXTRA_TEXT);
            if(shared!=null && shared.length()<=4096)input.setText(shared);
            else result.setText("Shared text is absent or exceeds the limit.");
            intent.removeExtra(Intent.EXTRA_TEXT);
        }
    }
    static String review(String text) {
        if(text.isEmpty()||text.length()>4096)return "Enter a nonempty message within 4096 characters.";
        String n=Normalizer.normalize(text,Normalizer.Form.NFKC).toLowerCase(Locale.ROOT);
        if(n.matches("(?s).*(enter|share|send|provide).{0,30}(upi pin|otp|verification code).{0,100}(receive|cashback|refund).*") ||
           n.matches("(?s).*(digital arrest|money laundering).{0,100}(video call|do not disconnect).*") ||
           n.matches("(?s).*(account|kyc).{0,50}(will be blocked|update now|suspended).*"))
            return "Warning signs found. Stop and verify the request independently. Never enter a UPI PIN merely to receive money.";
        return "No supported warning signs found. This does not establish safety. Verify independently.";
    }
}
