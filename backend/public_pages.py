from flask import Blueprint, render_template

public_pages = Blueprint("public_pages", __name__)


@public_pages.get("/features")
def features():
    return render_template("features.html")


@public_pages.get("/security")
def security():
    return render_template("security.html")
