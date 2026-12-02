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
        title.setText(R.string.title); title.setTextSize(25);
        layout.addView(title);
        TextView help=new TextView(this); help.setText(R.string.help); layout.addView(help);
        input=new EditText(this); input.setHint(R.string.input); input.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_FLAG_MULTI_LINE); input.setFilters(new InputFilter[]{new InputFilter.LengthFilter(4096)}); input.setSaveEnabled(false); layout.addView(input);
        Button check=new Button(this);check.setText(R.string.review);layout.addView(check);
        result=new TextView(this);result.setTextIsSelectable(false);result.setSaveEnabled(false);layout.addView(result);
        check.setOnClickListener(v->{String value=input.getText().toString();input.setText("");result.setText(review(value));});
        Button clear=new Button(this);clear.setText(R.string.clear);clear.setOnClickListener(v->{input.setText("");result.setText("");});layout.addView(clear);
        Button payment=new Button(this); payment.setText(R.string.payment_check); layout.addView(payment);
        payment.setOnClickListener(v->{input.setText("");result.setText(R.string.payment_warning);});
        ScrollView scroll=new ScrollView(this);scroll.addView(layout);setContentView(scroll);
        Intent intent=getIntent();
        if(Intent.ACTION_SEND.equals(intent.getAction()) && "text/plain".equals(intent.getType())){
            CharSequence shared=intent.getCharSequenceExtra(Intent.EXTRA_TEXT);
            if(shared!=null && shared.length()<=4096)input.setText(shared);
            else result.setText(R.string.shared_invalid);
            intent.removeExtra(Intent.EXTRA_TEXT);
        }
    }
    static int review(String text) {
        if(text.isEmpty()||text.length()>4096)return R.string.invalid;
        String n=Normalizer.normalize(text,Normalizer.Form.NFKC).toLowerCase(Locale.ROOT);
        if(n.startsWith("upi://pay") || n.matches("(?s).*(enter|share|send|provide).{0,30}(upi pin|otp|verification code).{0,100}(receive|cashback|refund).*") ||
           n.matches("(?s).*(digital arrest|money laundering).{0,100}(video call|do not disconnect).*") ||
           n.matches("(?s).*(account|kyc).{0,50}(will be blocked|update now|suspended).*"))
            return R.string.warning;
        return R.string.inconclusive;
    }
}
