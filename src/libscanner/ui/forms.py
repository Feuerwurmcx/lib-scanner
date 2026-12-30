"""The forms of the pages and what may be entered in them.

Context, namespace, selector and container end up as arguments of ``kubectl``:
nothing may look like an option.
"""
import re
import unicodedata
from typing import Optional

from django import forms

from libscanner.ui import clients
from libscanner.ui.cluster import Target
from libscanner.ui.dojo import REASONS, DojoError, checked_base


def _has_control_characters(value: str) -> bool:
    return any(unicodedata.category(c) in ("Cc", "Cs") for c in value)


def _check_printable(value: str, label: str) -> None:
    if _has_control_characters(value):
        raise forms.ValidationError("%s enthält Steuerzeichen." % label)


def _check_argument(value: str, label: str) -> str:
    _check_printable(value, label)
    if value.startswith("-"):
        raise forms.ValidationError("%s darf nicht mit „-“ beginnen." % label)
    return value


class TextField(forms.CharField):
    """A text that is stored or shown: never the token, not even on the refused page."""

    def clean(self, value):
        if clients.contains_token(value or ""):
            raise forms.ValidationError("Das Feld enthält den Wert von DEFECTDOJO_TOKEN. "
                                        "Er wurde deshalb verworfen.")
        return super().clean(value)

    def bound_data(self, data, initial):
        shown = super().bound_data(data, initial)
        return "" if clients.contains_token(shown or "") else shown


class AddressForm(forms.Form):
    dojo_url = TextField(label="DefectDojo-URL",
                         error_messages={"required": "Trag die Adresse ein."})

    def clean_dojo_url(self) -> str:
        try:
            return checked_base(self.cleaned_data["dojo_url"])
        except DojoError as exc:
            raise forms.ValidationError(str(exc))


class TargetForm(forms.Form):
    """One row; a row that is left empty is no target."""

    context = TextField(required=False)
    namespace = TextField(required=False)
    selector = TextField(required=False)

    def clean_context(self) -> str:
        return _check_argument(self.cleaned_data["context"], "Kontext")

    def clean_namespace(self) -> str:
        return _check_argument(self.cleaned_data["namespace"], "Namespace")

    def clean_selector(self) -> str:
        return _check_argument(self.cleaned_data["selector"], "Selektor")

    def clean(self) -> dict:
        data = super().clean()
        if not self.errors and any(data.get(f) for f in ("context", "namespace", "selector")):
            missing = [name for field, name in (("context", "Kontext"), ("namespace", "Namespace"))
                       if not data.get(field)]
            if missing:
                raise forms.ValidationError(" ".join("%s fehlt." % name for name in missing))
        return data


class _TargetFormSet(forms.BaseFormSet):
    def clean(self) -> None:
        self.targets = []
        if any(self.errors):
            return
        for form in self.forms:
            data = form.cleaned_data
            if self._should_delete_form(form) or not data.get("namespace"):  # empty row
                continue
            target = Target(data["context"], data["namespace"], data["selector"])
            if target in self.targets:
                raise forms.ValidationError("Zwei Ziele sind gleich.")
            self.targets.append(target)
        if not self.targets:
            raise forms.ValidationError("Eine Umgebung braucht mindestens ein Ziel.")


TargetFormSet = forms.formset_factory(TargetForm, formset=_TargetFormSet, extra=2,
                                      can_delete=True, max_num=50, validate_max=True)


class EnvironmentForm(forms.Form):
    tag = TextField(strip=False, error_messages={"required": "Tag fehlt."})
    ignored = TextField(label="Ignorierte Container", required=False, strip=False)

    def __init__(self, *args, known_tags=(), with_tag=True, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._known_tags = known_tags
        if not with_tag:  # the tag of an environment stays
            del self.fields["tag"]

    def clean_tag(self) -> str:
        tag = self.cleaned_data["tag"]
        _check_printable(tag, "Tag")
        # tags are compared exactly; only what was typed by hand is trimmed
        if tag not in self._known_tags:
            tag = tag.strip()
        if not tag:
            raise forms.ValidationError("Tag fehlt.")
        return tag

    def clean_ignored(self) -> list:
        value = self.cleaned_data["ignored"]
        _check_printable(value, "Container")
        names = [n for n in re.split(r"[,\s]+", value) if n]
        return list(dict.fromkeys(_check_argument(n, "Container") for n in names))


class PlainTagForm(forms.Form):
    tag = TextField(strip=False, error_messages={"required": "Tag fehlt."})

    def clean_tag(self) -> str:
        tag = self.cleaned_data["tag"]
        _check_printable(tag, "Tag")
        return tag


_GONE_TARGET = "Diese Umgebung gibt es so nicht mehr. Wähle sie noch einmal."


class RunForm(forms.Form):
    """A new run. Context and namespace come from the database, by the target's id."""

    target = forms.ChoiceField(error_messages={"required": "Wähle eine Umgebung.",
                                               "invalid_choice": _GONE_TARGET})
    selector = TextField(error_messages={"required": "Selektor fehlt."})
    container = TextField(error_messages={"required": "Container fehlt."})

    def __init__(self, *args, targets=(), **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._targets = {str(t.pk): t for t in targets}
        self.fields["target"].choices = [(pk, pk) for pk in self._targets]

    def clean_target(self):
        return self._targets[self.cleaned_data["target"]]

    def clean_selector(self) -> str:
        return _check_argument(self.cleaned_data["selector"], "Selektor")

    def clean_container(self) -> str:
        return _check_argument(self.cleaned_data["container"], "Container")


class ReportForm(forms.Form):
    """A report of one of the valid runs that are handed in."""

    run = forms.ChoiceField(error_messages={"required": "Wähle einen gültigen Lauf.",
                                            "invalid_choice": "Wähle einen gültigen Lauf."})
    tag = TextField(strip=False, error_messages={"required": "Tag fehlt."})
    coverage = TextField(error_messages={"required": "Testabdeckung fehlt."})
    image_digest = TextField(required=False)

    def __init__(self, *args, runs=(), known_tags=(), **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._runs = {str(r.pk): r for r in runs}
        self._known_tags = known_tags
        self.fields["run"].choices = [(pk, pk) for pk in self._runs]

    def clean_run(self):
        return self._runs[self.cleaned_data["run"]]

    def clean_tag(self) -> str:
        tag = self.cleaned_data["tag"]
        _check_printable(tag, "Tag")
        # as for environments: only what was typed by hand is trimmed
        if tag not in self._known_tags:
            tag = tag.strip()
        if not tag:
            raise forms.ValidationError("Tag fehlt.")
        return tag

    def clean_coverage(self) -> float:
        text = self.cleaned_data["coverage"]
        if re.fullmatch(r"[0-9]+([.,][0-9]+)?", text):
            value = float(text.replace(",", "."))
            if value <= 100:
                return value
        raise forms.ValidationError("Die Testabdeckung muss eine Zahl von 0 bis 100 sein.")

    def clean_image_digest(self) -> Optional[str]:
        digest = self.cleaned_data["image_digest"]
        _check_printable(digest, "Image-Digest")
        return digest or None

    def clean(self) -> dict:
        data = super().clean()
        run = data.get("run")
        if not run or "image_digest" not in data:
            return data
        digest = data["image_digest"]
        if digest and digest not in run.digests:
            self.add_error("image_digest", "Diesen Image-Digest hat der Lauf nicht.")
        elif not digest and len(run.digests) > 1:
            self.add_error("image_digest", "Die Pods dieses Laufs haben verschiedene Images. "
                                           "Trag den Digest ein, für den der Bericht gelten "
                                           "soll.")
        return data


class CloseForm(forms.Form):
    """Findings of the report that is handed in, to be closed with one comment."""

    finding = forms.MultipleChoiceField(error_messages={
        "required": "Hak mindestens ein Finding an.",
        "invalid_choice": "Ein angehaktes Finding steht nicht in diesem Bericht."})
    grund = forms.ChoiceField(choices=[(r, r) for r in REASONS], error_messages={
        "required": "Wähle einen Grund.", "invalid_choice": "Wähle einen Grund."})
    kommentar = forms.CharField(error_messages={"required": "Schreib einen Kommentar."})

    def __init__(self, *args, report, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.fields["finding"].choices = [
            (f["finding_id"], f["finding_id"]) for f in report.data["findings"]]

    def shown(self, finding_id: str) -> str:
        """What the page the form came from showed of the checks; "" if it does not say."""
        return self.data.get("stand-" + finding_id, "")

    def clean_finding(self) -> list:
        return list(dict.fromkeys(self.cleaned_data["finding"]))

    def clean_kommentar(self) -> str:
        comment = self.cleaned_data["kommentar"]
        if clients.contains_token(comment):
            raise forms.ValidationError("Der Kommentar enthält den Wert von DEFECTDOJO_TOKEN. "
                                        "Er wurde deshalb verworfen.")
        return comment.replace("\r\n", "\n")  # browsers send CRLF
