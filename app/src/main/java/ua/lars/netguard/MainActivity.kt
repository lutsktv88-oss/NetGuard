package ua.lars.netguard

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import ua.lars.netguard.ui.AppRoot
import ua.lars.netguard.ui.theme.NetGuardTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            NetGuardTheme {
                AppRoot()
            }
        }
    }
}
