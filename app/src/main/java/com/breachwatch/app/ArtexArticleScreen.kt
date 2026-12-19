package com.breachwatch.app

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.List
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.MenuBook
import androidx.compose.material.icons.filled.OpenInNew
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.onClick
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.breachwatch.app.data.ArticleBlock
import com.breachwatch.app.data.ArticleParser
import com.breachwatch.app.data.ArticleStore
import com.breachwatch.app.data.ArtexArticle
import com.breachwatch.app.ui.theme.BreachWatchTokens
import com.breachwatch.app.ui.theme.LocalBreachColors
import kotlinx.coroutines.launch

/**
 * ARTEX article card + full-screen paper (v3.2.2). The card is
 * deliberately not an alert: no severity badge, no affected
 * count, no breach date, no verification badge. Colours come
 * only from the v3.2.1 C-Token palette.
 */
@Composable
fun ArtexArticleCard(
    read: Boolean,
    onOpen: () -> Unit,
    onDismiss: () -> Unit
) {
    val colors = LocalBreachColors.current
    Surface(
        color = BreachWatchTokens.Surface,
        shape = RoundedCornerShape(12.dp),
        border = BorderStroke(1.dp, colors.outline),
        modifier = Modifier.fillMaxWidth()
            .semantics {
                onClick(label = "مضمون کھولیں: آرٹیکس کیا ہے؟") {
                    onOpen(); true
                }
            }
            .clickable { onOpen() }
    ) {
        Row(Modifier.height(IntrinsicSize.Min)) {
            Box(
                Modifier.width(4.dp).fillMaxHeight()
                    .background(BreachWatchTokens.Primary)
            )
            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Rtl) {
                Column(Modifier.padding(14.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            Icons.Default.MenuBook,
                            contentDescription = null,
                            tint = BreachWatchTokens.PrimaryText,
                            modifier = Modifier.size(20.dp)
                        )
                        Spacer(Modifier.width(6.dp))
                        Surface(
                            color = BreachWatchTokens.Surface,
                            shape = RoundedCornerShape(50),
                            border = BorderStroke(
                                1.dp, BreachWatchTokens.PrimaryText
                            )
                        ) {
                            Text(
                                ArtexArticle.LABEL,
                                color = BreachWatchTokens.PrimaryText,
                                fontSize = 12.sp,
                                modifier = Modifier.padding(
                                    horizontal = 8.dp, vertical = 2.dp
                                )
                            )
                        }
                        if (!read) {
                            Spacer(Modifier.width(8.dp))
                            Box(
                                Modifier.size(8.dp).clip(CircleShape)
                                    .background(BreachWatchTokens.Primary)
                            )
                            Spacer(Modifier.width(4.dp))
                            Text(
                                "نیا",
                                color = BreachWatchTokens.PrimaryText,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.Bold
                            )
                        } else {
                            Spacer(Modifier.width(8.dp))
                            Icon(
                                Icons.Default.Check,
                                contentDescription = null,
                                tint = BreachWatchTokens.Muted,
                                modifier = Modifier.size(16.dp)
                            )
                            Text(
                                "پڑھا ہوا",
                                color = BreachWatchTokens.Muted,
                                fontSize = 12.sp
                            )
                        }
                        Spacer(Modifier.weight(1f))
                        IconButton(
                            onClick = onDismiss,
                            modifier = Modifier.size(48.dp)
                                .semantics {
                                    contentDescription =
                                        "مضمون کارڈ چھپائیں"
                                }
                        ) {
                            Icon(
                                Icons.Default.Close,
                                contentDescription = null,
                                tint = BreachWatchTokens.Muted
                            )
                        }
                    }
                    Text(
                        ArtexArticle.TITLE,
                        color = BreachWatchTokens.OnSurface,
                        fontWeight = FontWeight.Bold,
                        fontSize = 19.sp,
                        lineHeight = 30.sp,
                        textAlign = TextAlign.Start
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        ArtexArticle.SUMMARY,
                        color = BreachWatchTokens.OnSurfaceVariant,
                        fontSize = 15.sp,
                        lineHeight = 26.sp,
                        textAlign = TextAlign.Start
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(
                        ArtexArticle.META_LINE +
                            " · دسمبر 2026 کے ذرائع پر مبنی",
                        color = BreachWatchTokens.Muted,
                        fontSize = 12.sp,
                        textAlign = TextAlign.Start
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ArtexArticleScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val blocks = remember {
        try {
            val text = context.assets.open(ArtexArticle.ASSET_PATH)
                .bufferedReader(Charsets.UTF_8).use { it.readText() }
            ArticleParser.parse(text)
        } catch (_: Exception) {
            null
        }
    }
    LaunchedEffect(Unit) { ArticleStore.setRead(context, true) }

    val resumeIndex = remember {
        if (blocks == null) 0 else ArticleStore.scrollIndex(context)
            .coerceAtMost((blocks.size - 1).coerceAtLeast(0))
    }
    val listState = rememberLazyListState(
        initialFirstVisibleItemIndex = resumeIndex
    )
    var showResumeLine by remember { mutableStateOf(resumeIndex > 0) }
    var showContents by remember { mutableStateOf(false) }

    LaunchedEffect(listState) {
        snapshotFlow { listState.firstVisibleItemIndex }
            .collect { ArticleStore.setScrollIndex(context, it) }
    }

    Column(Modifier.fillMaxSize()) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.fillMaxWidth()
                .background(BreachWatchTokens.Surface)
                .padding(horizontal = 4.dp, vertical = 4.dp)
        ) {
            IconButton(
                onClick = onBack,
                modifier = Modifier.size(48.dp)
                    .semantics { contentDescription = "واپس" }
            ) {
                Icon(
                    Icons.AutoMirrored.Filled.ArrowBack,
                    contentDescription = null,
                    tint = BreachWatchTokens.OnSurface
                )
            }
            Text(
                "آرٹیکس — آگاہی مضمون",
                color = BreachWatchTokens.OnSurface,
                fontWeight = FontWeight.Bold,
                fontSize = 16.sp,
                modifier = Modifier.weight(1f)
            )
            IconButton(
                onClick = { showContents = true },
                modifier = Modifier.size(48.dp)
                    .semantics { contentDescription = "فہرست" }
            ) {
                Icon(
                    Icons.AutoMirrored.Filled.List,
                    contentDescription = null,
                    tint = BreachWatchTokens.OnSurface
                )
            }
            IconButton(
                onClick = {
                    val intent = Intent(Intent.ACTION_SEND).apply {
                        type = "text/plain"
                        putExtra(Intent.EXTRA_TEXT, ArtexArticle.shareText())
                    }
                    try {
                        context.startActivity(
                            Intent.createChooser(intent, "مضمون بھیجیں")
                        )
                    } catch (_: Exception) { }
                },
                modifier = Modifier.size(48.dp)
                    .semantics { contentDescription = "مضمون بھیجیں" }
            ) {
                Icon(
                    Icons.Default.Share,
                    contentDescription = null,
                    tint = BreachWatchTokens.OnSurface
                )
            }
            IconButton(
                onClick = {
                    val clipboard = context.getSystemService(
                        Context.CLIPBOARD_SERVICE
                    ) as ClipboardManager
                    clipboard.setPrimaryClip(
                        ClipData.newPlainText(
                            "ARTEX article", ArtexArticle.shareText()
                        )
                    )
                    Toast.makeText(context, "نقل ہو گیا", Toast.LENGTH_SHORT)
                        .show()
                },
                modifier = Modifier.size(48.dp)
                    .semantics { contentDescription = "نقل کریں" }
            ) {
                Icon(
                    Icons.Default.ContentCopy,
                    contentDescription = null,
                    tint = BreachWatchTokens.OnSurface
                )
            }
        }
        if (showResumeLine) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 4.dp)
            ) {
                Text(
                    "جہاں چھوڑا تھا وہیں سے جاری ہے",
                    color = BreachWatchTokens.Muted,
                    fontSize = 13.sp,
                    modifier = Modifier.weight(1f)
                )
                TextButton(onClick = {
                    showResumeLine = false
                    scope.launch { listState.animateScrollToItem(0) }
                }) {
                    Text(
                        "شروع سے پڑھیں",
                        color = BreachWatchTokens.PrimaryText
                    )
                }
            }
        }
        if (blocks == null) {
            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Text(
                    "مضمون کھل نہیں سکا۔ واپس جا کر دوبارہ کوشش کریں۔\n" +
                        "The article could not be opened.",
                    color = BreachWatchTokens.Muted,
                    fontSize = 15.sp,
                    lineHeight = 26.sp,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.padding(24.dp)
                )
            }
        } else {
            Box(
                Modifier.fillMaxSize(),
                contentAlignment = Alignment.TopCenter
            ) {
                CompositionLocalProvider(
                    LocalLayoutDirection provides LayoutDirection.Rtl
                ) {
                    LazyColumn(
                        state = listState,
                        modifier = Modifier.widthIn(max = 680.dp)
                            .fillMaxHeight()
                            .padding(horizontal = 16.dp),
                        contentPadding = PaddingValues(vertical = 12.dp)
                    ) {
                        itemsIndexed(blocks) { _, block ->
                            ArticleBlockView(block) { number ->
                                val idx = ArticleParser
                                    .sourceBlockIndex(blocks, number)
                                if (idx >= 0) {
                                    scope.launch {
                                        listState.animateScrollToItem(idx)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (showContents && blocks != null) {
        ModalBottomSheet(onDismissRequest = { showContents = false }) {
            CompositionLocalProvider(
                LocalLayoutDirection provides LayoutDirection.Rtl
            ) {
                Column(
                    Modifier.verticalScroll(rememberScrollState())
                        .padding(horizontal = 16.dp, vertical = 8.dp)
                ) {
                    Text(
                        "فہرست",
                        color = BreachWatchTokens.OnSurface,
                        fontWeight = FontWeight.Bold,
                        fontSize = 18.sp,
                        modifier = Modifier.semantics { heading() }
                    )
                    Spacer(Modifier.height(8.dp))
                    blocks.forEachIndexed { index, block ->
                        if (block is ArticleBlock.Heading && block.level >= 2) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier.fillMaxWidth()
                                    .heightIn(min = 48.dp)
                                    .clickable {
                                        showContents = false
                                        scope.launch {
                                            listState.animateScrollToItem(index)
                                        }
                                    }
                                    .padding(
                                        start = if (block.level == 3) 24.dp
                                        else 0.dp,
                                        top = 6.dp, bottom = 6.dp
                                    )
                            ) {
                                Text(
                                    block.text,
                                    color = if (block.level == 2) {
                                        BreachWatchTokens.OnSurface
                                    } else BreachWatchTokens.Muted,
                                    fontSize = if (block.level == 2) 16.sp
                                    else 14.sp,
                                    lineHeight = 26.sp,
                                    fontWeight = if (block.level == 2) {
                                        FontWeight.SemiBold
                                    } else FontWeight.Normal
                                )
                            }
                        }
                    }
                    Spacer(Modifier.height(16.dp))
                }
            }
        }
    }
}

@Composable
private fun ArticleBlockView(
    block: ArticleBlock,
    onCitationTap: (Int) -> Unit
) {
    val context = LocalContext.current
    when (block) {
        is ArticleBlock.Heading -> {
            val (size, line) = when (block.level) {
                1 -> 26.sp to 40.sp
                2 -> 22.sp to 34.sp
                else -> 19.sp to 30.sp
            }
            Spacer(Modifier.height(if (block.level == 1) 4.dp else 24.dp))
            Text(
                block.text,
                color = BreachWatchTokens.OnSurface,
                fontWeight = FontWeight.Bold,
                fontSize = size,
                lineHeight = line,
                textAlign = TextAlign.Start,
                modifier = Modifier.semantics { heading() }
            )
            Spacer(Modifier.height(8.dp))
        }
        is ArticleBlock.Paragraph -> {
            SelectionContainer {
                Text(
                    block.text,
                    color = BreachWatchTokens.OnSurfaceVariant,
                    fontSize = 17.sp,
                    lineHeight = 29.sp,
                    textAlign = TextAlign.Start
                )
            }
            val citations = ArticleParser.citationsIn(block.text)
                .filter { it in 1..ArtexArticle.SOURCE_URLS.size }
            if (citations.isNotEmpty()) {
                Row(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    modifier = Modifier.padding(top = 2.dp)
                ) {
                    Text(
                        "حوالہ:",
                        color = BreachWatchTokens.Muted,
                        fontSize = 13.sp
                    )
                    citations.forEach { number ->
                        Text(
                            "[$number]",
                            color = BreachWatchTokens.PrimaryText,
                            fontSize = 13.sp,
                            textDecoration = TextDecoration.Underline,
                            modifier = Modifier
                                .heightIn(min = 48.dp)
                                .clickable { onCitationTap(number) }
                                .padding(horizontal = 4.dp, vertical = 12.dp)
                                .semantics {
                                    contentDescription =
                                        "ماخذ نمبر $number پر جائیں"
                                }
                        )
                    }
                }
            }
            Spacer(Modifier.height(12.dp))
        }
        is ArticleBlock.Source -> {
            Surface(
                color = BreachWatchTokens.Surface,
                shape = RoundedCornerShape(10.dp),
                border = BorderStroke(
                    1.dp, LocalBreachColors.current.outline
                ),
                modifier = Modifier.fillMaxWidth()
                    .padding(bottom = 10.dp)
                    .semantics {
                        onClick(label = "ماخذ نمبر ${block.number} کھولیں") {
                            openSource(context, block.url); true
                        }
                    }
                    .clickable { openSource(context, block.url) }
            ) {
                Column(Modifier.padding(12.dp)) {
                    Text(
                        "${block.number}۔ ${block.description}",
                        color = BreachWatchTokens.OnSurface,
                        fontSize = 15.sp,
                        lineHeight = 26.sp,
                        textAlign = TextAlign.Start
                    )
                    Spacer(Modifier.height(4.dp))
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            Icons.Default.OpenInNew,
                            contentDescription = null,
                            tint = BreachWatchTokens.PrimaryText,
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(Modifier.width(6.dp))
                        CompositionLocalProvider(
                            LocalLayoutDirection provides
                                LayoutDirection.Ltr
                        ) {
                            Text(
                                block.url,
                                color = BreachWatchTokens.PrimaryText,
                                fontSize = 13.sp,
                                lineHeight = 19.sp,
                                textDecoration = TextDecoration.Underline,
                                textAlign = TextAlign.Start
                            )
                        }
                    }
                }
            }
        }
    }
}

private fun openSource(context: Context, url: String) {
    try {
        context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
    } catch (_: Exception) {
        Toast.makeText(
            context,
            "انٹرنیٹ نہیں ہے — مضمون آف لائن پڑھا جا سکتا ہے، " +
                "ماخذ کے لیے انٹرنیٹ چاہیے",
            Toast.LENGTH_LONG
        ).show()
    }
}
